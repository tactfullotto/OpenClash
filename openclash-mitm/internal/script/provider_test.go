package script

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoaderPathConfinement(t *testing.T) {
	dir := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.js")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	l, err := NewLoader(dir, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Relative path inside l.Dir is allowed.
	code, err := l.Load("rel", Provider{Path: filepath.Join("sub", "ok.js"), Payload: "rel-ok"})
	if err != nil || code != "rel-ok" {
		t.Fatalf("relative inside dir failed: code=%q err=%v", code, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "sub", "ok.js")); err != nil {
		t.Fatalf("expected file inside l.Dir: %v", err)
	}

	// Absolute path inside l.Dir is allowed.
	absInside := filepath.Join(dir, "inside.js")
	code, err = l.Load("abs", Provider{Path: absInside, Payload: "abs-ok"})
	if err != nil || code != "abs-ok" {
		t.Fatalf("absolute inside dir failed: code=%q err=%v", code, err)
	}

	// Escaping paths must be rejected.
	badPaths := []string{
		"/etc/crontabs/root",
		"../../etc/passwd",
		"..",
		".",
		outsideFile,
		filepath.Join(dir+"-evil", "x.js"),
	}
	for _, bp := range badPaths {
		if _, err := l.Load("bad", Provider{Path: bp, Payload: "evil"}); err == nil {
			t.Errorf("expected error for escaping path %q, got nil", bp)
		}
	}
}

func TestLoaderDownloadBackoffSchedule(t *testing.T) {
	want := []time.Duration{
		150 * time.Millisecond,
		300 * time.Millisecond,
		600 * time.Millisecond,
		1200 * time.Millisecond,
	}
	if len(downloadBackoffs) != len(want) {
		t.Fatalf("backoffs len = %d, want %d", len(downloadBackoffs), len(want))
	}
	for i := range want {
		if downloadBackoffs[i] != want[i] {
			t.Errorf("downloadBackoffs[%d] = %v, want %v", i, downloadBackoffs[i], want[i])
		}
	}
}

func withFastBackoffs(t *testing.T) {
	t.Helper()
	orig := downloadBackoffs
	downloadBackoffs = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	t.Cleanup(func() { downloadBackoffs = orig })
}

func TestLoaderDownloadRetryTransientHTTP(t *testing.T) {
	withFastBackoffs(t)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		switch n {
		case 1:
			w.WriteHeader(http.StatusBadGateway)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 3:
			w.WriteHeader(http.StatusGatewayTimeout)
		default:
			_, _ = w.Write([]byte("$done({});"))
		}
	}))
	defer srv.Close()

	l, err := NewLoader(t.TempDir(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	code, err := l.Load("transient", Provider{URL: srv.URL})
	if err != nil {
		t.Fatalf("expected retry success, got %v", err)
	}
	if code != "$done({});" {
		t.Fatalf("code = %q", code)
	}
	if got := attempts.Load(); got != 4 {
		t.Fatalf("attempts = %d, want 4", got)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLoaderDownloadRetryDialError(t *testing.T) {
	withFastBackoffs(t)

	var (
		attempts atomic.Int32
		prevReq  *http.Request
	)
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req == prevReq {
				t.Errorf("request was reused across retry attempts")
			}
			prevReq = req
			if attempts.Add(1) <= 2 {
				return nil, errors.New("dial tcp 127.0.0.1:7898: connect: connection refused")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("$done({body:'ok'});")),
				Header:     make(http.Header),
			}, nil
		}),
	}
	l, err := NewLoader(t.TempDir(), client)
	if err != nil {
		t.Fatal(err)
	}
	code, err := l.Load("dial", Provider{URL: "http://example.invalid/s.js"})
	if err != nil {
		t.Fatalf("expected success after dial retries, got %v", err)
	}
	if code != "$done({body:'ok'});" {
		t.Fatalf("code = %q", code)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
}

func TestLoaderDownloadNoRetry4xx(t *testing.T) {
	withFastBackoffs(t)

	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound} {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(status)
		}))
		l, err := NewLoader(t.TempDir(), srv.Client())
		if err != nil {
			srv.Close()
			t.Fatal(err)
		}
		_, err = l.Load("no-retry", Provider{URL: srv.URL})
		srv.Close()
		if err == nil {
			t.Fatalf("status %d: expected error", status)
		}
		if got := attempts.Load(); got != 1 {
			t.Errorf("status %d: attempts = %d, want 1 (must not retry 4xx)", status, got)
		}
	}
}

func TestLoaderDownloadMaxRetriesExhausted(t *testing.T) {
	withFastBackoffs(t)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	l, err := NewLoader(t.TempDir(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Load("exhaust", Provider{URL: srv.URL}); err == nil {
		t.Fatal("expected error after exhausting retries")
	}
	if got := attempts.Load(); got != 5 {
		t.Fatalf("attempts = %d, want 5 (1 initial + 4 retries)", got)
	}
}

func TestLoaderCacheInvalidatesOnURLChange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3.js":
			_, _ = w.Write([]byte("// v3"))
		case "/v4.js":
			_, _ = w.Write([]byte("// v4"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	l, err := NewLoader(t.TempDir(), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	c1, err := l.Load("WeatherKit.response", Provider{URL: srv.URL + "/v3.js", Interval: 86400})
	if err != nil || c1 != "// v3" {
		t.Fatalf("v3 load: code=%q err=%v", c1, err)
	}
	c2, err := l.Load("WeatherKit.response", Provider{URL: srv.URL + "/v4.js", Interval: 86400})
	if err != nil || c2 != "// v4" {
		t.Fatalf("v4 load after URL change: code=%q err=%v", c2, err)
	}
}
