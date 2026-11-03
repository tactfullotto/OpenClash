package proxy

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vernesong/OpenClash/openclash-mitm/internal/rewrite"
)

// ECHConfig controls Encrypted Client Hello for selected upstream hosts.
type ECHConfig struct {
	// Enabled turns ECH on for matching hosts.
	Enabled bool
	// DialIP, if set, forces the TCP dial / CONNECT target to this IP while
	// keeping tls.Config.ServerName as the real hostname (inner SNI).
	DialIP string
	// Hosts are Stash-style hostname patterns (e.g. "*.x.com", "+.twimg.com").
	Hosts []string
	// ConfigList is a raw ECHConfigList. When empty, ConfigDNS is queried.
	ConfigList []byte
	// ConfigDNS is the HTTPS RR name used to fetch ECH configs (default cloudflare-ech.com).
	ConfigDNS string
	// DoHURL is the DNS-over-HTTPS JSON endpoint used to fetch ConfigDNS.
	DoHURL string
	// FragSize splits the first TLS write into N-byte chunks (0 disables).
	FragSize int
	// FragDelay is the pause between fragment writes.
	FragDelay time.Duration
	// RefreshEvery refreshes the ECHConfigList from DNS. Zero disables refresh.
	RefreshEvery time.Duration
}

type echState struct {
	cfg     ECHConfig
	matcher *rewrite.HostMatcher
	mu      sync.RWMutex
	list    []byte
	fetched time.Time
}

func newECHState(cfg ECHConfig) (*echState, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.ConfigDNS == "" {
		cfg.ConfigDNS = "cloudflare-ech.com"
	}
	if cfg.DoHURL == "" {
		cfg.DoHURL = "https://cloudflare-dns.com/dns-query"
	}
	if cfg.FragDelay <= 0 && cfg.FragSize > 0 {
		cfg.FragDelay = 30 * time.Millisecond
	}
	if cfg.RefreshEvery <= 0 {
		cfg.RefreshEvery = time.Hour
	}
	hosts := cfg.Hosts
	if len(hosts) == 0 {
		hosts = []string{
			"x.com", "www.x.com", "api.x.com", "*.x.com", "+.x.com",
			"abs.twimg.com", "pbs.twimg.com", "video.twimg.com", "*.twimg.com", "+.twimg.com",
			"twitter.com", "*.twitter.com", "+.twitter.com",
			"t.co", "*.t.co", "+.t.co",
		}
	}
	matcher, errs := rewrite.NewHostMatcher(hosts)
	if len(errs) > 0 && matcher.Empty() {
		return nil, fmt.Errorf("ech hosts: %v", errs[0])
	}
	st := &echState{cfg: cfg, matcher: matcher, list: append([]byte(nil), cfg.ConfigList...)}
	if len(st.list) == 0 {
		if err := st.refresh(context.Background()); err != nil {
			return nil, fmt.Errorf("fetch ech config: %w", err)
		}
	}
	return st, nil
}

func (e *echState) matches(host string) bool {
	if e == nil || !e.cfg.Enabled {
		return false
	}
	return e.matcher.Match(host, 443)
}

func (e *echState) configList(ctx context.Context) ([]byte, error) {
	e.mu.RLock()
	list := append([]byte(nil), e.list...)
	age := time.Since(e.fetched)
	e.mu.RUnlock()
	if len(list) > 0 && (e.cfg.RefreshEvery <= 0 || age < e.cfg.RefreshEvery) {
		return list, nil
	}
	if err := e.refresh(ctx); err != nil {
		if len(list) > 0 {
			return list, nil // stale is better than failing hard
		}
		return nil, err
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]byte(nil), e.list...), nil
}

func (e *echState) refresh(ctx context.Context) error {
	list, err := fetchECHConfigList(ctx, e.cfg.DoHURL, e.cfg.ConfigDNS)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.list = list
	e.fetched = time.Now()
	e.mu.Unlock()
	return nil
}

var echParamRe = regexp.MustCompile(`(?:^|\s)ech=([A-Za-z0-9+/=]+)`)

type dohJSON struct {
	Status int `json:"Status"`
	Answer []struct {
		Data string `json:"data"`
	} `json:"Answer"`
}

func fetchECHConfigList(ctx context.Context, dohURL, name string) ([]byte, error) {
	if list, err := fetchECHViaDoH(ctx, dohURL, name); err == nil {
		return list, nil
	} else if list, digErr := fetchECHViaDig(ctx, name); digErr == nil {
		return list, nil
	} else {
		return nil, fmt.Errorf("doh: %v; dig: %v", err, digErr)
	}
}

func fetchECHViaDoH(ctx context.Context, dohURL, name string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dohURL+"?name="+name+"&type=HTTPS", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("DoH HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var parsed dohJSON
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	if parsed.Status != 0 || len(parsed.Answer) == 0 {
		return nil, fmt.Errorf("no HTTPS RR for %s (status=%d)", name, parsed.Status)
	}
	for _, a := range parsed.Answer {
		m := echParamRe.FindStringSubmatch(a.Data)
		if len(m) < 2 {
			continue
		}
		return base64.StdEncoding.DecodeString(m[1])
	}
	return nil, fmt.Errorf("HTTPS RR for %s has no ech= param", name)
}

func fetchECHViaDig(ctx context.Context, name string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "dig", "+short", "HTTPS", name, "@1.1.1.1")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	m := echParamRe.FindStringSubmatch(string(out))
	if len(m) < 2 {
		return nil, fmt.Errorf("dig HTTPS %s: no ech=", name)
	}
	return base64.StdEncoding.DecodeString(m[1])
}

// dialTLS opens a TLS connection to addr, optionally using ECH + pinned IP.
func (s *Server) dialTLS(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dialAddr := addr
	useECH := s.ech != nil && s.ech.matches(host)
	if useECH && s.ech.cfg.DialIP != "" {
		dialAddr = net.JoinHostPort(s.ech.cfg.DialIP, port)
	}

	raw, err := s.dialUpstream(ctx, "tcp", dialAddr)
	if err != nil {
		return nil, err
	}
	if useECH && s.ech.cfg.FragSize > 0 {
		raw = &fragmentConn{Conn: raw, size: s.ech.cfg.FragSize, delay: s.ech.cfg.FragDelay}
	}

	cfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: s.cfg.SkipServerCertVerify,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	if useECH {
		list, err := s.ech.configList(ctx)
		if err != nil {
			raw.Close()
			return nil, fmt.Errorf("ech config: %w", err)
		}
		cfg.EncryptedClientHelloConfigList = list
		cfg.MinVersion = tls.VersionTLS13
	}

	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	st := tc.ConnectionState()
	if useECH {
		s.log.Info("upstream tls", "host", host, "dial", dialAddr, "ech", st.ECHAccepted, "alpn", st.NegotiatedProtocol)
	}
	return tc, nil
}

// fragmentConn splits the first Write into fixed-size chunks.
type fragmentConn struct {
	net.Conn
	size           int
	delay          time.Duration
	firstWriteDone bool
}

func (c *fragmentConn) Write(b []byte) (int, error) {
	if c.firstWriteDone || c.size <= 0 || len(b) <= c.size {
		c.firstWriteDone = true
		return c.Conn.Write(b)
	}
	c.firstWriteDone = true
	total := 0
	for i := 0; i < len(b); i += c.size {
		end := i + c.size
		if end > len(b) {
			end = len(b)
		}
		n, err := c.Conn.Write(b[i:end])
		total += n
		if err != nil {
			return total, err
		}
		if c.delay > 0 && end < len(b) {
			time.Sleep(c.delay)
		}
	}
	return total, nil
}
