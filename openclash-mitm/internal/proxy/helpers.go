package proxy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vernesong/OpenClash/openclash-mitm/internal/rewrite"
)

// transparentGIF is a 1x1 transparent GIF used by reject-img.
var transparentGIF, _ = base64.StdEncoding.DecodeString("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

// requestURL reconstructs the absolute URL the client asked for. Default
// ports are omitted so patterns like ^https://host/ match.
func requestURL(r *http.Request, info *connInfo) string {
	if info == nil && r.URL.IsAbs() {
		return r.URL.String()
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if host == "" && info != nil {
		host = info.authority()
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		if (scheme == "https" && p == "443") || (scheme == "http" && p == "80") {
			host = h
			if strings.Contains(h, ":") {
				host = "[" + h + "]"
			}
		}
	} else if info != nil && !((scheme == "https" && info.port == 443) || (scheme == "http" && info.port == 80)) {
		host = net.JoinHostPort(strings.Trim(host, "[]"), fmt.Sprint(info.port))
	}
	return scheme + "://" + host + r.URL.RequestURI()
}

func parseURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("missing host in %q", s)
	}
	return u, nil
}

func writeReject(w http.ResponseWriter, action rewrite.URLAction) {
	h := w.Header()
	switch action {
	case rewrite.ActionReject200:
		h.Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
	case rewrite.ActionRejectImg:
		h.Set("Content-Type", "image/gif")
		h.Set("Content-Length", fmt.Sprint(len(transparentGIF)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(transparentGIF)
	case rewrite.ActionRejectDict:
		h.Set("Content-Type", "application/json")
		h.Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	case rewrite.ActionRejectArray:
		h.Set("Content-Type", "application/json")
		h.Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("[]"))
	default:
		h.Set("Content-Length", "0")
		w.WriteHeader(http.StatusNotFound)
	}
}

// readLimited reads at most limit bytes. ok is false when the body is larger;
// the bytes read so far are returned so the caller can stitch the stream back.
func readLimited(r io.Reader, limit int64) (data []byte, ok bool, err error) {
	data, err = io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return data, false, err
	}
	return data, int64(len(data)) <= limit, nil
}

var errDecodedTooLarge = errors.New("decoded body exceeds limit")

func readDecoded(r io.Reader, limit int64) ([]byte, error) {
	if limit > 0 {
		out, err := io.ReadAll(io.LimitReader(r, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(out)) > limit {
			return nil, fmt.Errorf("%w (%d bytes)", errDecodedTooLarge, limit)
		}
		return out, nil
	}
	return io.ReadAll(r)
}

// decodeBody undoes Content-Encoding. It returns the encoding that was removed.
// When limit > 0, decompressed reads are bounded to limit bytes.
func decodeBody(body []byte, encoding string, limit int64) ([]byte, string, error) {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return body, "", nil
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, "", fmt.Errorf("gzip: %w", err)
		}
		defer zr.Close()
		out, err := readDecoded(zr, limit)
		if err != nil {
			return nil, "", fmt.Errorf("gzip: %w", err)
		}
		return out, encoding, nil
	case "deflate":
		// HTTP "deflate" is meant to be zlib wrapped, but raw deflate is common.
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			out, rerr := readDecoded(zr, limit)
			_ = zr.Close()
			if rerr == nil {
				return out, encoding, nil
			}
			if errors.Is(rerr, errDecodedTooLarge) {
				return nil, "", fmt.Errorf("deflate: %w", rerr)
			}
		}
		fr := flate.NewReader(bytes.NewReader(body))
		defer fr.Close()
		out, err := readDecoded(fr, limit)
		if err != nil {
			return nil, "", fmt.Errorf("deflate: %w", err)
		}
		return out, encoding, nil
	}
	return nil, "", fmt.Errorf("unsupported Content-Encoding %q", encoding)
}

var errSNIPeeked = errors.New("sni peeked")

type readOnlyConn struct {
	r io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c readOnlyConn) Write([]byte) (int, error)        { return 0, errSNIPeeked }
func (c readOnlyConn) Close() error                     { return nil }
func (c readOnlyConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c readOnlyConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c readOnlyConn) SetDeadline(time.Time) error      { return nil }
func (c readOnlyConn) SetReadDeadline(time.Time) error  { return nil }
func (c readOnlyConn) SetWriteDeadline(time.Time) error { return nil }

// peekClientHelloSNI extracts the TLS Server Name Indication (SNI) from the
// leading TLS ClientHello record without consuming bytes from the stream.
// The returned *bufio.Reader must replace br so any bytes read beyond br's
// internal buffer size remain available for subsequent TLS handshakes or passthrough.
func peekClientHelloSNI(br *bufio.Reader) (string, *bufio.Reader) {
	hdr, err := br.Peek(5)
	if err != nil || len(hdr) < 5 || hdr[0] != 0x16 || hdr[1] != 0x03 {
		return "", br
	}
	recLen := int(hdr[3])<<8 | int(hdr[4])
	if recLen <= 0 || recLen > 16384 {
		return "", br
	}
	total := 5 + recLen
	var rec []byte
	if total <= br.Size() {
		if peeked, perr := br.Peek(total); perr == nil {
			rec = peeked
		}
	}
	if rec == nil {
		buf := make([]byte, total)
		n, rerr := io.ReadFull(br, buf)
		br = bufio.NewReaderSize(io.MultiReader(bytes.NewReader(buf[:n]), br), 4096)
		if rerr != nil || n < total {
			return "", br
		}
		rec = buf[:n]
	}
	var sni string
	srv := tls.Server(readOnlyConn{r: bytes.NewReader(rec)}, &tls.Config{
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			sni = chi.ServerName
			return nil, errSNIPeeked
		},
	})
	_ = srv.Handshake()
	sni = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), ".")
	return sni, br
}

// isUpgradeRequest reports whether r asks to switch protocols (for example WebSocket).
func isUpgradeRequest(r *http.Request) bool {
	if r == nil || strings.TrimSpace(r.Header.Get("Upgrade")) == "" {
		return false
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}
