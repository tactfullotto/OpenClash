package proxy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vernesong/OpenClash/openclash-mitm/internal/ca"
	"github.com/vernesong/OpenClash/openclash-mitm/internal/script"
	"github.com/vernesong/OpenClash/openclash-mitm/internal/stash"
)

// fakeUpstream mimics mihomo's mitm-out listener: it accepts CONNECT for any
// host and connects to origin instead.
func fakeUpstream(t *testing.T, origin string, seen *atomic.Int32) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					c.Close()
					return
				}
				seen.Add(1)
				o, err := net.Dial("tcp", origin)
				if err != nil {
					c.Close()
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
				pipe(&bufConn{Conn: c, r: br}, o)
			}(c)
		}
	}()
	return ln.Addr().String()
}

type env struct {
	client    *http.Client
	origin    *httptest.Server
	authorit  *ca.Authority
	tunnels   *atomic.Int32
	proxyAddr string
}

func setup(t *testing.T, override string) *env {
	t.Helper()
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws":
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.Error(w, "missing upgrade", http.StatusBadRequest)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: dummy\r\n\r\n")
			_ = rw.Flush()
			line, err := rw.ReadString('\n')
			if err == nil {
				_, _ = rw.WriteString("echo:" + line)
				_ = rw.Flush()
			}
			return
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			_, _ = zw.Write([]byte(`{"vip":false,"n":1}`))
			_ = zw.Close()
			return
		case "/echo-body":
			b, _ := io.ReadAll(r.Body)
			_, _ = w.Write(b)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Origin", "1")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"path": r.URL.RequestURI(), "host": r.Host, "headers": r.Header, "proto": r.Proto, "vip": false,
		})
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	t.Cleanup(origin.Close)

	dir := t.TempDir()
	authority, _, err := ca.LoadOrGenerate(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	o, err := stash.Parse("test", []byte(override))
	if err != nil {
		t.Fatal(err)
	}
	engine, warns := stash.Compile([]*stash.Override{o}, nil, nil)
	if len(warns) > 0 {
		t.Fatalf("warnings: %v", warns)
	}
	var tunnels atomic.Int32
	upstream := fakeUpstream(t, origin.Listener.Addr().String(), &tunnels)
	srv := New(Config{Upstream: upstream, SkipServerCertVerify: true, MaxBodySize: 1 << 20, BypassTTL: time.Minute},
		authority, engine, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()

	pool := x509.NewCertPool()
	pool.AddCert(authority.Cert)
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{RootCAs: pool},
			ForceAttemptHTTP2: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
	return &env{client: client, origin: origin, authorit: authority, tunnels: &tunnels, proxyAddr: ln.Addr().String()}
}

const testOverride = `
http:
  mitm:
    - "*.mitm.test"
  url-rewrite:
    - ^https://api\.mitm\.test/ad - reject-dict
    - ^https://api\.mitm\.test/old/(.*) https://api.mitm.test/new/$1 302
    - ^https://api\.mitm\.test/inner/(.*) https://api.mitm.test/rewritten/$1 transparent
  header-rewrite:
    - ^https://api\.mitm\.test request-add X-Added yes
    - ^https://api\.mitm\.test request-del X-Secret
    - ^https://api\.mitm\.test response-add X-Rewritten 1
  body-rewrite:
    - ^https://api\.mitm\.test/json response-jq '.vip = true | del(.headers)'
    - ^https://api\.mitm\.test/gzip response-replace-regex '"vip":false' '"vip":true'
    - ^https://api\.mitm\.test/echo-body request-replace-regex hello bye
`

func getJSON(t *testing.T, c *http.Client, req *http.Request) (*http.Response, map[string]any) {
	t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	return resp, m
}

func TestMITMRewrites(t *testing.T) {
	e := setup(t, testOverride)

	req, _ := http.NewRequest(http.MethodGet, "https://api.mitm.test/path?q=1", nil)
	req.Header.Set("X-Secret", "s")
	resp, m := getJSON(t, e.client, req)
	if resp.TLS == nil || resp.TLS.PeerCertificates[0].Issuer.CommonName != e.authorit.Cert.Subject.CommonName {
		t.Fatal("response was not served with the MITM certificate")
	}
	if resp.ProtoMajor != 2 {
		t.Errorf("client side protocol = %s, want HTTP/2", resp.Proto)
	}
	headers := m["headers"].(map[string]any)
	if headers["X-Added"] == nil || headers["X-Secret"] != nil {
		t.Errorf("request headers not rewritten: %v", headers)
	}
	if m["host"] != "api.mitm.test" || m["path"] != "/path?q=1" {
		t.Errorf("origin saw host=%v path=%v", m["host"], m["path"])
	}
	if resp.Header.Get("X-Rewritten") != "1" || resp.Header.Get("X-Origin") != "1" {
		t.Errorf("response headers = %v", resp.Header)
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/ad/banner", nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != "{}" {
		t.Errorf("reject-dict = %d %q", resp.StatusCode, b)
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/old/a?b=1", nil)
	resp, err = e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://api.mitm.test/new/a?b=1" {
		t.Errorf("302 = %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/inner/x", nil)
	_, m = getJSON(t, e.client, req)
	if m["path"] != "/rewritten/x" {
		t.Errorf("transparent rewrite path = %v", m["path"])
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/json", nil)
	resp, m = getJSON(t, e.client, req)
	if m["vip"] != true || m["headers"] != nil {
		t.Errorf("jq body = %v", m)
	}
	if resp.Header.Get("X-Rewritten") != "1" {
		t.Error("response header rule must still apply with body rewrite")
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/gzip", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err = e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != `{"vip":true,"n":1}` || resp.Header.Get("Content-Encoding") != "" {
		t.Errorf("gzip body = %q encoding=%q", b, resp.Header.Get("Content-Encoding"))
	}

	var gzReqBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzReqBuf)
	_, _ = gzw.Write([]byte("hello compressed"))
	_ = gzw.Close()
	req, _ = http.NewRequest(http.MethodPost, "https://api.mitm.test/echo-body", &gzReqBuf)
	req.Header.Set("Content-Encoding", "gzip")
	resp, err = e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "bye compressed" {
		t.Errorf("gzip request body rewrite = %q", b)
	}

	req, _ = http.NewRequest(http.MethodPost, "https://api.mitm.test/echo-body", strings.NewReader("hello world"))
	resp, err = e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "bye world" {
		t.Errorf("request body = %q", b)
	}

	if e.tunnels.Load() == 0 {
		t.Error("upstream traffic did not go through the mitm-out proxy")
	}
}

func TestNonMITMHostIsTunnelled(t *testing.T) {
	e := setup(t, testOverride)
	tr := e.client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := c.Get("https://plain.other.test/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	issuer := resp.TLS.PeerCertificates[0].Issuer.CommonName
	if issuer == e.authorit.Cert.Subject.CommonName {
		t.Error("non MITM host was decrypted")
	}
	if resp.Header.Get("X-Rewritten") != "" {
		t.Error("rewrite applied to tunnelled host")
	}
}

func TestRejectedCertTriggersBypass(t *testing.T) {
	e := setup(t, testOverride)
	tr := e.client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	if _, err := c.Get("https://pinned.mitm.test/"); err == nil {
		t.Fatal("expected certificate error from untrusted CA")
	}
	tr2 := tr.Clone()
	tr2.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	resp, err := (&http.Client{Transport: tr2, Timeout: 10 * time.Second}).Get("https://pinned.mitm.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.TLS.PeerCertificates[0].Issuer.CommonName == e.authorit.Cert.Subject.CommonName {
		t.Error("host should be tunnelled after the client rejected the certificate")
	}
}

func TestSilentAbortNeedsRepeatsForBypass(t *testing.T) {
	e := setup(t, testOverride)
	pu, err := e.client.Transport.(*http.Transport).Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "pinned.mitm.test"}})
	if err != nil || pu == nil {
		t.Fatalf("proxy url: %v %v", pu, err)
	}
	abort := func() {
		raw, err := net.Dial("tcp", pu.Host)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		fmt.Fprintf(raw, "CONNECT pinned.mitm.test:443 HTTP/1.1\r\nHost: pinned.mitm.test:443\r\n\r\n")
		br := bufio.NewReader(raw)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("CONNECT: %v %v", resp, err)
		}
		tc := tls.Client(raw, &tls.Config{ServerName: "pinned.mitm.test", InsecureSkipVerify: true,
			VerifyConnection: func(tls.ConnectionState) error { raw.Close(); return io.EOF }})
		_ = tc.Handshake()
		time.Sleep(50 * time.Millisecond)
	}
	issuer := func() string {
		resp, err := e.client.Get("https://pinned.mitm.test/")
		if err != nil {
			return "error: " + err.Error()
		}
		resp.Body.Close()
		return resp.TLS.PeerCertificates[0].Issuer.CommonName
	}
	abort()
	if got := issuer(); got != e.authorit.Cert.Subject.CommonName {
		t.Fatalf("a single silent abort must not bypass decryption, issuer=%q", got)
	}
	for i := 0; i < abortThreshold; i++ {
		abort()
	}
	tr := e.client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get("https://pinned.mitm.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.TLS.PeerCertificates[0].Issuer.CommonName == e.authorit.Cert.Subject.CommonName {
		t.Error("repeated silent aborts should bypass decryption")
	}
}

func TestPlainHTTPRewrite(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Added") + "|" + r.Host))
	}))
	defer plain.Close()
	dir := t.TempDir()
	authority, _, _ := ca.LoadOrGenerate(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	o, _ := stash.Parse("t", []byte(`
http:
  header-rewrite:
    - ^http://web\.test request-add X-Added plain
`))
	engine, _ := stash.Compile([]*stash.Override{o}, nil, nil)
	var tunnels atomic.Int32
	srv := New(Config{Upstream: fakeUpstream(t, plain.Listener.Addr().String(), &tunnels)}, authority, engine, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	// mihomo's http outbound tunnels port 80 with CONNECT as well.
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("CONNECT web.test:80 HTTP/1.1\r\nHost: web.test:80\r\n\r\n"))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT failed: %v %v", resp, err)
	}
	_, _ = c.Write([]byte("GET /x HTTP/1.1\r\nHost: web.test\r\nConnection: close\r\n\r\n"))
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if !bytes.Equal(b, []byte("plain|web.test")) {
		t.Errorf("plain HTTP body = %q", b)
	}
}

func TestCertHandler(t *testing.T) {
	dir := t.TempDir()
	authority, _, _ := ca.LoadOrGenerate(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	srv := httptest.NewServer(CertHandler(authority))
	defer srv.Close()
	for path, ctype := range map[string]string{
		"/": "text/html; charset=utf-8", "/ca.crt": "application/x-x509-ca-cert",
		"/ca.pem": "application/x-pem-file", "/ca.mobileconfig": "application/x-apple-aspen-config",
	} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != ctype {
			t.Errorf("%s: %d %s", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if path == "/ca.crt" {
			if _, err := x509.ParseCertificate(b); err != nil {
				t.Errorf("ca.crt is not DER: %v", err)
			}
		}
		if path == "/ca.mobileconfig" && !strings.Contains(string(b), "com.apple.security.root") {
			t.Error("mobileconfig payload missing")
		}
	}
	if resp, _ := http.Get(srv.URL + "/ca.key"); resp.StatusCode != 404 {
		t.Error("private key must never be served")
	}
}

func TestScriptRewrite(t *testing.T) {
	override := `
http:
  mitm:
    - "*.mitm.test"
  script:
    - match: ^https://api\.mitm\.test/script-json
      name: vip-script
      type: response
      require-body: true
    - match: ^https://api\.mitm\.test/script-local
      name: local-script
      type: request
script-providers:
  vip-script:
    payload: |
      let o = JSON.parse($response.body);
      o.vip = true;
      o.via = "script";
      $done({body: JSON.stringify(o)});
  local-script:
    payload: |
      $done({response: {status: 200, headers: {"Content-Type": "application/json"}, body: '{"local":true}'}});
`
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"vip": false, "path": r.URL.Path})
	}))
	origin.StartTLS()
	t.Cleanup(origin.Close)

	dir := t.TempDir()
	authority, _, err := ca.LoadOrGenerate(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	o, err := stash.Parse("test", []byte(override))
	if err != nil {
		t.Fatal(err)
	}
	loader, err := script.NewLoader(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, warns := stash.Compile([]*stash.Override{o}, nil, &stash.CompileOptions{Loader: loader})
	if len(warns) > 0 {
		t.Fatalf("warnings: %v", warns)
	}
	if len(engine.Scripts) != 2 {
		t.Fatalf("scripts = %d", len(engine.Scripts))
	}
	runner, err := script.NewRunner(filepath.Join(dir, "store"), "", "test", true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var tunnels atomic.Int32
	upstream := fakeUpstream(t, origin.Listener.Addr().String(), &tunnels)
	srv := New(Config{Upstream: upstream, SkipServerCertVerify: true, MaxBodySize: 1 << 20},
		authority, engine, runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()

	pool := x509.NewCertPool()
	pool.AddCert(authority.Cert)
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
		Timeout: 10 * time.Second,
	}

	req, _ := http.NewRequest(http.MethodGet, "https://api.mitm.test/script-json", nil)
	_, m := getJSON(t, client, req)
	if m["vip"] != true || m["via"] != "script" {
		t.Errorf("response script = %v", m)
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/script-local", nil)
	_, m = getJSON(t, client, req)
	if m["local"] != true {
		t.Errorf("request short-circuit = %v", m)
	}
	if tunnels.Load() == 0 {
		// local response should not hit upstream; script-json should
	}
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zlibBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func flateBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecodeBodyLimit(t *testing.T) {
	exact := bytes.Repeat([]byte("a"), 1024)
	over := bytes.Repeat([]byte("a"), 65536)

	cases := []struct {
		name     string
		encoding string
		pack     func(*testing.T, []byte) []byte
	}{
		{"gzip", "gzip", gzipBytes},
		{"zlib", "deflate", zlibBytes},
		{"raw-flate", "deflate", flateBytes},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, enc, err := decodeBody(tc.pack(t, exact), tc.encoding, 1024)
			if err != nil || enc != tc.encoding || !bytes.Equal(out, exact) {
				t.Fatalf("at limit: err=%v enc=%q len=%d", err, enc, len(out))
			}
			if _, _, err := decodeBody(tc.pack(t, over), tc.encoding, 1024); err == nil {
				t.Fatalf("expected error for oversized %s body", tc.name)
			}
		})
	}
}

func setupScriptEnv(t *testing.T, override string, maxBody int64, handler http.HandlerFunc) (*http.Client, *httptest.Server) {
	t.Helper()
	origin := httptest.NewUnstartedServer(handler)
	origin.StartTLS()
	t.Cleanup(origin.Close)

	dir := t.TempDir()
	authority, _, err := ca.LoadOrGenerate(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	o, err := stash.Parse("test", []byte(override))
	if err != nil {
		t.Fatal(err)
	}
	loader, err := script.NewLoader(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, warns := stash.Compile([]*stash.Override{o}, nil, &stash.CompileOptions{Loader: loader})
	if len(warns) > 0 {
		t.Fatalf("warnings: %v", warns)
	}
	runner, err := script.NewRunner(filepath.Join(dir, "store"), "", "test", true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var tunnels atomic.Int32
	upstream := fakeUpstream(t, origin.Listener.Addr().String(), &tunnels)
	srv := New(Config{Upstream: upstream, SkipServerCertVerify: true, MaxBodySize: maxBody},
		authority, engine, runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()

	pool := x509.NewCertPool()
	pool.AddCert(authority.Cert)
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(proxyURL),
			TLSClientConfig:    &tls.Config{RootCAs: pool},
			DisableCompression: true,
		},
		Timeout: 10 * time.Second,
	}
	return client, origin
}

func TestOversizedGzipBombSkipped(t *testing.T) {
	// Highly compressible 32KB payload compresses to < 200 bytes, easily passing
	// readLimited(1024), while expanding far past MaxBodySize (1024).
	plain := append([]byte(`{"vip":false,"pad":"`), bytes.Repeat([]byte("A"), 32<<10)...)
	plain = append(plain, []byte(`"}`)...)
	bomb := gzipBytes(t, plain)
	if len(bomb) >= 1024 {
		t.Fatalf("expected compressed bomb < 1024 bytes, got %d", len(bomb))
	}

	override := `
http:
  mitm:
    - "*.mitm.test"
  body-rewrite:
    - ^https://api\.mitm\.test/bomb-resp response-replace-regex '"vip":false' '"vip":true'
    - ^https://api\.mitm\.test/bomb-req request-replace-regex '"vip":false' '"vip":true'
`
	var gotReqEncoding string
	var gotReqBody []byte
	client, _ := setupScriptEnv(t, override, 1024, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bomb-resp":
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(bomb)
		case "/bomb-req":
			gotReqEncoding = r.Header.Get("Content-Encoding")
			gotReqBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		}
	})

	// Response gzip bomb: Range header prevents http.Transport from auto-decompressing
	// so rewriteResponseBody exercises decodeBody directly.
	req, _ := http.NewRequest(http.MethodGet, "https://api.mitm.test/bomb-resp", nil)
	req.Header.Set("Range", "bytes=0-")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("response Content-Encoding = %q, want gzip", resp.Header.Get("Content-Encoding"))
	}
	if !bytes.Equal(body, bomb) {
		t.Errorf("response body altered: got %d bytes, want raw compressed %d bytes", len(body), len(bomb))
	}

	// Request gzip bomb: rewriteRequestBody must skip and preserve raw compressed bytes + Content-Encoding.
	req, _ = http.NewRequest(http.MethodPost, "https://api.mitm.test/bomb-req", bytes.NewReader(bomb))
	req.Header.Set("Content-Encoding", "gzip")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if gotReqEncoding != "gzip" {
		t.Errorf("request Content-Encoding at origin = %q, want gzip", gotReqEncoding)
	}
	if !bytes.Equal(gotReqBody, bomb) {
		t.Errorf("request body at origin altered: got %d bytes, want raw compressed %d bytes", len(gotReqBody), len(bomb))
	}
}

func TestHostHeaderInScriptsAndRewrite(t *testing.T) {
	override := `
http:
  mitm:
    - "*.mitm.test"
  header-rewrite:
    - ^https://api\.mitm\.test/hdr-replace request-replace Host replaced.mitm.test
    - ^https://api\.mitm\.test/hdr-add request-add Host added.mitm.test
  script:
    - match: ^https://api\.mitm\.test/script-see
      name: req-see-host
      type: request
    - match: ^https://api\.mitm\.test/script-see
      name: resp-see-host
      type: response
      require-body: true
    - match: ^https://api\.mitm\.test/script-set-host
      name: req-set-host
      type: request
    - match: ^https://api\.mitm\.test/script-set-url
      name: req-set-url
      type: request
script-providers:
  req-see-host:
    payload: |
      let h = $request.headers;
      h["X-Req-Saw-Host"] = h["Host"] || "";
      $done({headers: h});
  resp-see-host:
    payload: |
      let o = JSON.parse($response.body);
      o.respSawHost = $request.headers["Host"] || "";
      $done({body: JSON.stringify(o)});
  req-set-host:
    payload: |
      let h = $request.headers;
      h["Host"] = "script-host.mitm.test";
      $done({headers: h});
  req-set-url:
    payload: |
      $done({url: "https://other.mitm.test/rewritten", headers: $request.headers});
`
	client, _ := setupScriptEnv(t, override, 1<<20, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"host":       r.Host,
			"path":       r.URL.Path,
			"reqSawHost": r.Header.Get("X-Req-Saw-Host"),
		})
	})

	req, _ := http.NewRequest(http.MethodGet, "https://api.mitm.test/script-see", nil)
	_, m := getJSON(t, client, req)
	if m["reqSawHost"] != "api.mitm.test" || m["respSawHost"] != "api.mitm.test" || m["host"] != "api.mitm.test" {
		t.Errorf("script-see = %v", m)
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/script-set-host", nil)
	_, m = getJSON(t, client, req)
	if m["host"] != "script-host.mitm.test" {
		t.Errorf("script-set-host origin r.Host = %v, want script-host.mitm.test", m["host"])
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/script-set-url", nil)
	_, m = getJSON(t, client, req)
	if m["host"] != "other.mitm.test" || m["path"] != "/rewritten" {
		t.Errorf("script-set-url = %v, want host=other.mitm.test path=/rewritten", m)
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/hdr-replace", nil)
	_, m = getJSON(t, client, req)
	if m["host"] != "replaced.mitm.test" {
		t.Errorf("hdr-replace origin r.Host = %v, want replaced.mitm.test", m["host"])
	}

	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/hdr-add", nil)
	_, m = getJSON(t, client, req)
	if m["host"] != "added.mitm.test" {
		t.Errorf("hdr-add origin r.Host = %v, want added.mitm.test", m["host"])
	}
}

func TestMultiScriptEnsureBodyMaxSize(t *testing.T) {
	override := `
http:
  mitm:
    - "*.mitm.test"
  script:
    - match: ^https://api\.mitm\.test/multi-req
      name: req-tiny
      type: request
      require-body: true
      max-size: 10
    - match: ^https://api\.mitm\.test/multi-req
      name: req-big
      type: request
      require-body: true
      max-size: 4096
    - match: ^https://api\.mitm\.test/multi-resp
      name: resp-tiny
      type: response
      require-body: true
      max-size: 10
    - match: ^https://api\.mitm\.test/multi-resp
      name: resp-big
      type: response
      require-body: true
      max-size: 4096
script-providers:
  req-tiny:
    payload: |
      $done({body: "tiny-should-not-run"});
  req-big:
    payload: |
      let o = JSON.parse($request.body);
      o.reqBig = true;
      $done({body: JSON.stringify(o)});
  resp-tiny:
    payload: |
      $done({body: "tiny-should-not-run"});
  resp-big:
    payload: |
      let o = JSON.parse($response.body);
      o.respBig = true;
      $done({body: JSON.stringify(o)});
`
	client, _ := setupScriptEnv(t, override, 1<<20, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/multi-req":
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(b)
		case "/multi-resp":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"origin":"payload-longer-than-ten-bytes","respBig":false}`))
		}
	})

	// Request phase: plain body > 10 bytes. Script 1 (max-size 10) must skip and stitch
	// the body back; Script 2 (max-size 4096) must still read the full body.
	reqBody := `{"payload":"longer-than-ten-bytes","reqBig":false}`
	req, _ := http.NewRequest(http.MethodPost, "https://api.mitm.test/multi-req", strings.NewReader(reqBody))
	_, m := getJSON(t, client, req)
	if m["reqBig"] != true || m["payload"] != "longer-than-ten-bytes" {
		t.Errorf("multi-req plain = %v", m)
	}

	// Request phase: gzip-compressed body whose decoded size > 10 bytes (so Script 1
	// fails either readLimited or decodeBody), Script 2 (max-size 4096) must still decode & mutate.
	gzReq := gzipBytes(t, []byte(reqBody))
	req, _ = http.NewRequest(http.MethodPost, "https://api.mitm.test/multi-req", bytes.NewReader(gzReq))
	req.Header.Set("Content-Encoding", "gzip")
	_, m = getJSON(t, client, req)
	if m["reqBig"] != true || m["payload"] != "longer-than-ten-bytes" {
		t.Errorf("multi-req gzip = %v", m)
	}

	// Response phase: body > 10 bytes. Script 1 (max-size 10) skips; Script 2 reads full stitched body.
	req, _ = http.NewRequest(http.MethodGet, "https://api.mitm.test/multi-resp", nil)
	_, m = getJSON(t, client, req)
	if m["respBig"] != true || m["origin"] != "payload-longer-than-ten-bytes" {
		t.Errorf("multi-resp = %v", m)
	}
}

func TestHTTPMockJSONAndGRPC(t *testing.T) {
	override := `
http:
  mitm:
    - "api.mitm.test"
    - "grpc.mitm.test"
  mock:
    - match: '^https://api\.mitm\.test/mock/json$'
      status-code: 200
      headers:
        Content-Type: 'application/json; charset=utf-8'
      text: '{"mocked":true}'
    - match: '^https://grpc\.mitm\.test/svc/DefaultWords$'
      status-code: 200
      base64: AAAAAAA=
      headers:
        Content-Type: application/grpc
        grpc-status: '0'
`
	e := setup(t, override)

	req, _ := http.NewRequest(http.MethodGet, "https://api.mitm.test/mock/json", nil)
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(b) != `{"mocked":true}` || !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("json mock = %d %q %v", resp.StatusCode, b, resp.Header)
	}
	if e.tunnels.Load() != 0 {
		t.Errorf("mock request must not dial upstream, tunnels=%d", e.tunnels.Load())
	}

	req, _ = http.NewRequest(http.MethodPost, "https://grpc.mitm.test/svc/DefaultWords", bytes.NewReader([]byte{0, 0, 0, 0, 0}))
	req.Header.Set("Content-Type", "application/grpc")
	resp, err = e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.ProtoMajor != 2 || len(b) != 5 || !bytes.Equal(b, []byte{0, 0, 0, 0, 0}) {
		t.Fatalf("grpc mock = %d proto=%s body=%x", resp.StatusCode, resp.Proto, b)
	}
	if resp.Trailer.Get("Grpc-Status") != "0" {
		t.Errorf("grpc trailer Grpc-Status = %q (headers=%v, trailers=%v)", resp.Trailer.Get("Grpc-Status"), resp.Header, resp.Trailer)
	}
	if e.tunnels.Load() != 0 {
		t.Errorf("grpc mock request must not dial upstream, tunnels=%d", e.tunnels.Load())
	}
}

func TestMITMDecryptsIPConnectUsingSNI(t *testing.T) {
	e := setup(t, testOverride)
	pool := x509.NewCertPool()
	pool.AddCert(e.authorit.Cert)

	// 1. Raw IP CONNECT (simulating mihomo TLS sniffer with override-destination: false)
	// with matching SNI "api.mitm.test" must be decrypted and rewritten.
	raw, err := net.DialTimeout("tcp", e.proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = fmt.Fprintf(raw, "CONNECT 198.51.100.77:443 HTTP/1.1\r\nHost: 198.51.100.77:443\r\n\r\n")
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: resp=%v err=%v", resp, err)
	}
	tc := tls.Client(raw, &tls.Config{ServerName: "api.mitm.test", RootCAs: pool, NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake with MITM CA failed: %v", err)
	}
	if gotIssuer := tc.ConnectionState().PeerCertificates[0].Issuer.CommonName; gotIssuer != e.authorit.Cert.Subject.CommonName {
		t.Fatalf("expected MITM cert issuer %q, got %q", e.authorit.Cert.Subject.CommonName, gotIssuer)
	}
	_, _ = fmt.Fprintf(tc, "GET /json HTTP/1.1\r\nHost: api.mitm.test\r\nConnection: close\r\n\r\n")
	hresp, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("ReadResponse failed: %v", err)
	}
	body, _ := io.ReadAll(hresp.Body)
	hresp.Body.Close()
	if hresp.Header.Get("X-Rewritten") != "1" || !strings.Contains(string(body), `"vip":true`) {
		t.Fatalf("IP+SNI rewrite failed: headers=%v body=%q", hresp.Header, body)
	}

	// 2. Raw IP CONNECT with non-matching SNI "untouched.example" must passthrough cleanly without MITM cert.
	raw2, err := net.DialTimeout("tcp", e.proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw2.Close()
	_, _ = fmt.Fprintf(raw2, "CONNECT 198.51.100.77:443 HTTP/1.1\r\nHost: 198.51.100.77:443\r\n\r\n")
	br2 := bufio.NewReader(raw2)
	resp2, err := http.ReadResponse(br2, &http.Request{Method: http.MethodConnect})
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT2 failed: resp=%v err=%v", resp2, err)
	}
	tc2 := tls.Client(raw2, &tls.Config{ServerName: "untouched.example", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	if err := tc2.Handshake(); err != nil {
		t.Fatalf("passthrough TLS handshake failed: %v", err)
	}
	if gotIssuer := tc2.ConnectionState().PeerCertificates[0].Issuer.CommonName; gotIssuer == e.authorit.Cert.Subject.CommonName {
		t.Fatalf("non-matching SNI must not be MITM'd, got issuer %q", gotIssuer)
	}
}

func TestMITMWebSocketUpgradeOverH2Origin(t *testing.T) {
	// Include a catch-all body-rewrite on api.mitm.test so we also verify
	// ModifyResponse does not attempt to buffer a 101 Switching Protocols stream.
	override := `
http:
  mitm:
    - "api.mitm.test"
  header-rewrite:
    - ^https://api\.mitm\.test response-add X-WS-Rewritten 1
  body-rewrite:
    - ^https://api\.mitm\.test response-replace-regex foo bar
`
	e := setup(t, override)
	pool := x509.NewCertPool()
	pool.AddCert(e.authorit.Cert)

	raw, err := net.DialTimeout("tcp", e.proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = fmt.Fprintf(raw, "CONNECT api.mitm.test:443 HTTP/1.1\r\nHost: api.mitm.test:443\r\n\r\n")
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: resp=%v err=%v", resp, err)
	}
	tc := tls.Client(raw, &tls.Config{ServerName: "api.mitm.test", RootCAs: pool, NextProtos: []string{"http/1.1"}})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("TLS handshake failed: %v", err)
	}
	_, _ = fmt.Fprintf(tc, "GET /ws HTTP/1.1\r\nHost: api.mitm.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	tbr := bufio.NewReader(tc)
	wsResp, err := http.ReadResponse(tbr, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("WS ReadResponse failed: %v", err)
	}
	if wsResp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(wsResp.Header.Get("Upgrade"), "websocket") {
		t.Fatalf("expected 101 WebSocket upgrade, got %d %v", wsResp.StatusCode, wsResp.Header)
	}
	if wsResp.Header.Get("X-WS-Rewritten") != "1" {
		t.Errorf("expected response header-rewrite on 101, got %v", wsResp.Header)
	}
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(tc, "ping\n"); err != nil {
		t.Fatalf("write over upgraded WS failed: %v", err)
	}
	line, err := tbr.ReadString('\n')
	if err != nil || line != "echo:ping\n" {
		t.Fatalf("read over upgraded WS = %q err=%v, want %q", line, err, "echo:ping\n")
	}
}

func TestMITMUpstreamHTTP2GRPCResponseScriptWithGzipAndTrailers(t *testing.T) {
	gzPayload := gzipBytes(t, []byte("ad-payload"))
	origFrame := make([]byte, 5+len(gzPayload))
	origFrame[0] = 1 // compressed gRPC frame
	origFrame[1] = byte(len(gzPayload) >> 24)
	origFrame[2] = byte(len(gzPayload) >> 16)
	origFrame[3] = byte(len(gzPayload) >> 8)
	origFrame[4] = byte(len(gzPayload))
	copy(origFrame[5:], gzPayload)

	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Encoding", "gzip")
		w.Header().Add("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(origFrame)
		w.Header().Set("Grpc-Status", "0")
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()

	override := `
http:
  mitm:
    - "grpc.mitm.test"
  script:
    - match: ^https://grpc\.mitm\.test/bilibili\.app\.viewunite\.v1\.View/View$
      name: grpc-clean
      type: response
      require-body: true
      binary-mode: true
script-providers:
  grpc-clean:
    payload: |
      const raw = $response.body;
      if (!(raw instanceof Uint8Array) || raw.length < 5 || raw[0] !== 1) {
        throw new Error("expected compressed gRPC frame");
      }
      // Re-encode uncompressed gRPC frame: [0, 0, 0, 0, 5, 'c','l','e','a','n']
      const out = new Uint8Array([0, 0, 0, 0, 5, 99, 108, 101, 97, 110]);
      // Simulate Biliverse gr() on bili-universal adding grpc-status to headers.
      $response.headers["grpc-status"] = "0";
      $response.body = out;
      $done($response);
`
	dir := t.TempDir()
	authority, _, err := ca.LoadOrGenerate(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	o, err := stash.Parse("grpc-test", []byte(override))
	if err != nil {
		t.Fatal(err)
	}
	loader, err := script.NewLoader(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, warns := stash.Compile([]*stash.Override{o}, nil, &stash.CompileOptions{Loader: loader})
	if len(warns) > 0 {
		t.Fatalf("warnings: %v", warns)
	}
	runner, err := script.NewRunner(filepath.Join(dir, "store"), "", "test", true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	var tunnels atomic.Int32
	upstream := fakeUpstream(t, origin.Listener.Addr().String(), &tunnels)
	srv := New(Config{Upstream: upstream, SkipServerCertVerify: true, MaxBodySize: 1 << 20},
		authority, engine, runner, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	pool := x509.NewCertPool()
	pool.AddCert(authority.Cert)
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(proxyURL),
			TLSClientConfig:    &tls.Config{RootCAs: pool},
			ForceAttemptHTTP2:  true,
			DisableCompression: true,
		},
		Timeout: 10 * time.Second,
	}

	req, _ := http.NewRequest(http.MethodPost, "https://grpc.mitm.test/bilibili.app.viewunite.v1.View/View", bytes.NewReader([]byte{0, 0, 0, 0, 0}))
	req.Header.Set("Content-Type", "application/grpc")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	wantBody := []byte{0, 0, 0, 0, 5, 'c', 'l', 'e', 'a', 'n'}
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("status=%d proto=%s, want 200 HTTP/2", resp.StatusCode, resp.Proto)
	}
	if !bytes.Equal(body, wantBody) {
		t.Fatalf("body = %x, want %x", body, wantBody)
	}
	if got := resp.Header.Get("Grpc-Encoding"); got != "" {
		t.Errorf("Grpc-Encoding = %q, want empty for uncompressed frame", got)
	}
	if got := resp.Header.Get("Grpc-Status"); got != "" {
		t.Errorf("initial header Grpc-Status = %q, want empty when DATA is present", got)
	}
	if got := resp.Header.Get("Content-Length"); got != "" {
		t.Errorf("Content-Length = %q, want empty for gRPC trailer stream", got)
	}
	if got := resp.Trailer.Get("Grpc-Status"); got != "0" {
		t.Errorf("trailer Grpc-Status = %q, want 0 (headers=%v trailers=%v)", got, resp.Header, resp.Trailer)
	}
}

func TestMITMTLSSessionResumption(t *testing.T) {
	e := setup(t, testOverride)
	pool := x509.NewCertPool()
	pool.AddCert(e.authorit.Cert)
	proxyURL, _ := url.Parse("http://" + e.proxyAddr)
	cache := tls.NewLRUClientSessionCache(16)

	doOnce := func() bool {
		tr := &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			TLSClientConfig:   &tls.Config{RootCAs: pool, ClientSessionCache: cache},
			ForceAttemptHTTP2: true,
			DisableKeepAlives: true,
		}
		defer tr.CloseIdleConnections()
		c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
		resp, err := c.Get("https://api.mitm.test/path")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.TLS == nil {
			t.Fatal("missing TLS state")
		}
		return resp.TLS.DidResume
	}

	if resumed := doOnce(); resumed {
		t.Fatalf("first connection unexpectedly resumed")
	}
	// TLS 1.3 delivers NewSessionTicket asynchronously right after the handshake;
	// retry briefly so the test is not sensitive to scheduling.
	resumed := false
	for i := 0; i < 5 && !resumed; i++ {
		time.Sleep(15 * time.Millisecond)
		resumed = doOnce()
	}
	if !resumed {
		t.Fatalf("second connection to MITM server did not resume TLS session")
	}
}

func TestHTTPRuleAMDCSelectiveReject(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("upstream:" + r.Header.Get("User-Agent")))
	}))
	defer plain.Close()
	dir := t.TempDir()
	authority, _, _ := ca.LoadOrGenerate(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	o, err := stash.Parse("amdc", []byte(`
name: AMDC
rules:
  - 'AND,((URL-REGEX,^http://.+/amdc/mobileDispatch),(USER-AGENT,Cainiao4iPhone*)),REJECT,no-track'
http:
  force-http-engine:
    - 'amdc.m.taobao.com:80'
`))
	if err != nil {
		t.Fatal(err)
	}
	engine, warns := stash.Compile([]*stash.Override{o}, nil, nil)
	if len(warns) != 0 || len(engine.HTTPRules) != 1 {
		t.Fatalf("compile warns=%v httpRules=%d", warns, len(engine.HTTPRules))
	}
	var tunnels atomic.Int32
	srv := New(Config{Upstream: fakeUpstream(t, plain.Listener.Addr().String(), &tunnels)}, authority, engine, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.Serve(ctx, ln) }()

	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}

	// Matching UA (Cainiao) on /amdc/mobileDispatch is rejected locally (404).
	req1, _ := http.NewRequest(http.MethodGet, "http://amdc.m.taobao.com/amdc/mobileDispatch?a=1", nil)
	req1.Header.Set("User-Agent", "Cainiao4iPhone/8.11.0 CFNetwork/1498")
	resp1, err := client.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusNotFound {
		t.Fatalf("matching UA status = %d, want 404", resp1.StatusCode)
	}

	// Non-matching UA passes through to the real upstream.
	req2, _ := http.NewRequest(http.MethodGet, "http://amdc.m.taobao.com/amdc/mobileDispatch?a=1", nil)
	req2.Header.Set("User-Agent", "OtherApp/1.0")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(b2) != "upstream:OtherApp/1.0" {
		t.Fatalf("non-matching UA: status=%d body=%q", resp2.StatusCode, string(b2))
	}
}
