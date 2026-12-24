package script

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vernesong/OpenClash/openclash-mitm/internal/rewrite"
)

func testRunner(t *testing.T) *Runner {
	t.Helper()
	r, err := NewRunner(t.TempDir(), "", "test", true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func rule(t *testing.T, match, name, typ, code string, requireBody bool) *rewrite.ScriptRule {
	t.Helper()
	r, err := rewrite.NewScriptRule(match, name, typ, "t", requireBody, false, 5, 0, nil, code)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDoneNoopAndAbort(t *testing.T) {
	r := testRunner(t)
	res, err := r.Run(rule(t, "^https://a", "n", "request", `$done({})`, false), Input{URL: "https://a/", Method: "GET", Headers: http.Header{}})
	if err != nil || res.Kind != ResultNoop {
		t.Fatalf("noop: %+v %v", res, err)
	}
	res, err = r.Run(rule(t, "^https://a", "n", "request", `$done()`, false), Input{URL: "https://a/", Method: "GET", Headers: http.Header{}})
	if err != nil || res.Kind != ResultAbort {
		t.Fatalf("abort: %+v %v", res, err)
	}
}

func TestRequestMutateAndShortCircuit(t *testing.T) {
	r := testRunner(t)
	code := `
$done({
  url: "https://b.example/new",
  headers: {"X-Script": "1"},
  body: "changed"
});
`
	res, err := r.Run(rule(t, "^https://a", "n", "request", code, true), Input{
		URL: "https://a/", Method: "POST", Headers: http.Header{"A": []string{"1"}}, Body: []byte("old"),
	})
	if err != nil || res.Kind != ResultMutate {
		t.Fatalf("%+v %v", res, err)
	}
	if res.URL != "https://b.example/new" || res.Headers.Get("X-Script") != "1" || string(res.Body) != "changed" {
		t.Fatalf("mutate = %+v", res)
	}

	code = `$done({response: {status: 200, headers: {"Content-Type": "text/plain"}, body: "local"}});`
	res, err = r.Run(rule(t, "^https://a", "n", "request", code, false), Input{URL: "https://a/", Method: "GET", Headers: http.Header{}})
	if err != nil || res.Response == nil || string(res.Response.Body) != "local" {
		t.Fatalf("short-circuit = %+v %v", res, err)
	}
}

func TestResponseBodyRewrite(t *testing.T) {
	r := testRunner(t)
	code := `
let body = JSON.parse($response.body);
body.vip = true;
$done({body: JSON.stringify(body), headers: {"X-Out": "1"}});
`
	res, err := r.Run(rule(t, "^https://a", "n", "response", code, true), Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{"Content-Type": []string{"application/json"}},
		RespBody: []byte(`{"vip":false}`),
	})
	if err != nil || res.Kind != ResultMutate || !strings.Contains(string(res.Body), `"vip":true`) {
		t.Fatalf("%+v %v body=%q", res, err, res.Body)
	}
	if res.Headers.Get("X-Out") != "1" {
		t.Errorf("headers = %v", res.Headers)
	}
}

func TestCaseInsensitiveHeaders(t *testing.T) {
	r := testRunner(t)
	code := `
let ua = $request.headers["user-agent"];
let ct = $response.headers["content-type"];
$response.headers["content-type"] = "text/plain";
$done({body: ua + "|" + ct, headers: $response.headers});
`
	res, err := r.Run(rule(t, "^https://a", "n", "response", code, true), Input{
		URL: "https://a/", Method: "GET",
		Headers:     http.Header{"User-Agent": []string{"TestAgent/1.0"}},
		HasResponse: true, Status: 200,
		RespHeaders: http.Header{"Content-Type": []string{"application/json"}},
		RespBody:    []byte(`{}`),
	})
	if err != nil || string(res.Body) != "TestAgent/1.0|application/json" {
		t.Fatalf("case-insensitive headers failed: %+v %v body=%q", res, err, res.Body)
	}
	if res.Headers.Get("Content-Type") != "text/plain" {
		t.Errorf("updated Content-Type = %q", res.Headers.Get("Content-Type"))
	}
}

func TestScriptInfiniteLoopTimeout(t *testing.T) {
	r := testRunner(t)
	rl, err := rewrite.NewScriptRule("^https://a", "loop", "request", "t", false, false, 1, 0, nil, `while (true) {}`)
	if err != nil {
		t.Fatal(err)
	}
	rl.Timeout = 100 * time.Millisecond
	start := time.Now()
	_, err = r.Run(rl, Input{URL: "https://a/", Method: "GET", Headers: http.Header{}})
	if err == nil {
		t.Fatal("expected timeout error for infinite loop")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("infinite loop was not interrupted promptly: %v", elapsed)
	}
}

func TestPersistentStore(t *testing.T) {
	r := testRunner(t)
	code := `
$persistentStore.write("v1", "k1");
let v = $persistentStore.read("k1");
$done({body: v});
`
	res, err := r.Run(rule(t, "^https://a", "n", "response", code, true), Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{}, RespBody: []byte("{}"),
	})
	if err != nil || string(res.Body) != "v1" {
		t.Fatalf("%+v %v", res, err)
	}
	got, ok := r.Store.Read("k1")
	if !ok || got != "v1" {
		t.Errorf("store = %q %v", got, ok)
	}
	st1, err := os.Stat(r.Store.path)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if !r.Store.Write("v1", "k1") {
		t.Fatal("unchanged write returned false")
	}
	st2, err := os.Stat(r.Store.path)
	if err != nil {
		t.Fatal(err)
	}
	if !st1.ModTime().Equal(st2.ModTime()) {
		t.Errorf("store file rewritten despite unchanged value")
	}
}

func TestHTTPClientAndNotification(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"from":"origin"}`))
	}))
	defer origin.Close()

	r := testRunner(t)
	code := `
$notification.post("t", "s", "b");
$httpClient.get({url: "` + origin.URL + `/redirect"}, (err, resp, data) => {
  if (err) { $done({body: err}); return; }
  $done({body: resp.status + ":" + data});
});
`
	res, err := r.Run(rule(t, "^https://a", "n", "response", code, true), Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{}, RespBody: []byte("{}"),
	})
	if err != nil || !strings.Contains(string(res.Body), `200:{"from":"origin"}`) {
		t.Fatalf("redirect follow failed: %+v %v body=%q", res, err, res.Body)
	}

	noRedirCode := `
$httpClient.get({url: "` + origin.URL + `/redirect", "auto-redirect": false}, (err, resp, data) => {
  if (err) { $done({body: err}); return; }
  $done({body: String(resp.status)});
});
`
	res, err = r.Run(rule(t, "^https://a", "n", "response", noRedirCode, true), Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{}, RespBody: []byte("{}"),
	})
	if err != nil || string(res.Body) != "302" {
		t.Fatalf("auto-redirect=false failed: %+v %v body=%q", res, err, res.Body)
	}
}

func TestLoaderPayload(t *testing.T) {
	dir := t.TempDir()
	l, err := NewLoader(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	code, err := l.Load("demo", Provider{Payload: "console.log(1); $done({});"})
	if err != nil || !strings.Contains(code, "$done") {
		t.Fatalf("%q %v", code, err)
	}
	code2, err := l.Load("demo2", Provider{Path: filepath.Join(dir, "x.js"), Payload: "payload-only"})
	if err != nil || code2 != "payload-only" {
		t.Fatalf("%q %v", code2, err)
	}
}

type logEntry struct {
	level slog.Level
	log   string
}

type captureHandler struct {
	mu      sync.Mutex
	entries []logEntry
}

func (h *captureHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	var msg string
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "log" {
			msg = a.Value.String()
		}
		return true
	})
	h.mu.Lock()
	h.entries = append(h.entries, logEntry{level: r.Level, log: msg})
	h.mu.Unlock()
	return nil
}
func (h *captureHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(string) slog.Handler      { return h }

func TestConsoleAPILevels(t *testing.T) {
	ch := &captureHandler{}
	r, err := NewRunner(t.TempDir(), "", "test", true, slog.New(ch))
	if err != nil {
		t.Fatal(err)
	}
	code := `
console.log("l1", 2);
console.info("i1");
console.warn("w1");
console.error("e1");
console.debug("d1");
$done({});
`
	if _, err := r.Run(rule(t, "^https://a", "console-test", "request", code, false), Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
	}); err != nil {
		t.Fatal(err)
	}
	want := []logEntry{
		{level: slog.LevelInfo, log: "l1 2"},
		{level: slog.LevelInfo, log: "i1"},
		{level: slog.LevelWarn, log: "w1"},
		{level: slog.LevelError, log: "e1"},
		{level: slog.LevelDebug, log: "d1"},
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if len(ch.entries) != len(want) {
		t.Fatalf("entries = %+v, want %+v", ch.entries, want)
	}
	for i := range want {
		if ch.entries[i] != want[i] {
			t.Errorf("entry[%d] = %+v, want %+v", i, ch.entries[i], want[i])
		}
	}
}

func TestCaseInsensitiveHeadersProxy(t *testing.T) {
	r := testRunner(t)
	code := `
if (!("content-type" in $response.headers)) throw new Error("has lowercase failed");
if (!("CONTENT-TYPE" in $response.headers)) throw new Error("has uppercase failed");
if ("x-missing" in $response.headers) throw new Error("has missing should be false");
$response.headers["content-type"] = "text/plain";
let ctKeys = Object.keys($response.headers).filter(k => k.toLowerCase() === "content-type");
if (ctKeys.length !== 1 || ctKeys[0] !== "Content-Type") {
  throw new Error("duplicate or non-canonical key: " + JSON.stringify(ctKeys));
}
delete $response.headers["x-remove-me"];
if ("X-Remove-Me" in $response.headers || "x-remove-me" in $response.headers) {
  throw new Error("delete failed");
}
$response.headers["X-Added"] = "v1";
$response.headers["x-added"] = "v2";
$done({headers: $response.headers});
`
	res, err := r.Run(rule(t, "^https://a", "ci-proxy", "response", code, false), Input{
		URL: "https://a/", Method: "GET",
		Headers:     http.Header{"User-Agent": []string{"UA/1"}},
		HasResponse: true, Status: 200,
		RespHeaders: http.Header{
			"Content-Type": []string{"application/json"},
			"X-Remove-Me":  []string{"gone"},
		},
	})
	if err != nil {
		t.Fatalf("proxy test failed: %v", err)
	}
	if res.Headers.Get("Content-Type") != "text/plain" {
		t.Errorf("Content-Type = %q", res.Headers.Get("Content-Type"))
	}
	if res.Headers.Get("X-Remove-Me") != "" {
		t.Errorf("X-Remove-Me was not deleted: %q", res.Headers.Get("X-Remove-Me"))
	}
	if res.Headers.Get("X-Added") != "v2" {
		t.Errorf("X-Added = %q", res.Headers.Get("X-Added"))
	}
}

func TestHTTPClientMultiValueHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.Header().Add("X-Multi", "v1")
		w.Header().Add("X-Multi", "v2")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	r := testRunner(t)
	code := `
$httpClient.get({url: "` + srv.URL + `", headers: $request.headers}, (err, resp, data) => {
  if (err) { $done({body: "err:" + err}); return; }
  $done({body: resp.headers["set-cookie"] + "|" + resp.headers["X-MULTI"]});
});
`
	res, err := r.Run(rule(t, "^https://a", "multi-hdr", "response", code, true), Input{
		URL: "https://a/", Method: "GET",
		Headers:     http.Header{"X-Req": []string{"1"}},
		HasResponse: true, Status: 200, RespHeaders: http.Header{}, RespBody: []byte("{}"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Body) != "a=1, b=2|v1, v2" {
		t.Fatalf("body = %q, want %q", string(res.Body), "a=1, b=2|v1, v2")
	}
}

func TestHTTPClientAbortsOnDone(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(canceled)
	}))
	defer srv.Close()

	r := testRunner(t)
	code := `
$httpClient.get({url: "` + srv.URL + `", timeout: 10}, () => {});
setTimeout(() => $done({body: "early-done"}), 50);
`
	res, err := r.Run(rule(t, "^https://a", "abort-done", "response", code, true), Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{}, RespBody: []byte("{}"),
	})
	if err != nil || string(res.Body) != "early-done" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("server never received request")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("in-flight $httpClient request was not canceled on $done()")
	}
}

func TestHTTPClientAbortsOnScriptTimeout(t *testing.T) {
	canceled := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		close(canceled)
	}))
	defer srv.Close()

	r := testRunner(t)
	rl, err := rewrite.NewScriptRule("^https://a", "abort-timeout", "response", "t", true, false, 1, 0, nil,
		`$httpClient.get({url: "`+srv.URL+`", timeout: 10}, () => { $done({}); });`)
	if err != nil {
		t.Fatal(err)
	}
	rl.Timeout = 120 * time.Millisecond

	_, err = r.Run(rl, Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{}, RespBody: []byte("{}"),
	})
	if err == nil {
		t.Fatal("expected timeout error")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("in-flight $httpClient request was not canceled on script timeout")
	}
}

func TestScriptImmediateTimeoutRace(t *testing.T) {
	r := testRunner(t)
	rl, err := rewrite.NewScriptRule("^https://a", "tiny-timeout", "request", "t", false, false, 1, 0, nil, `while (true) {}`)
	if err != nil {
		t.Fatal(err)
	}
	rl.Timeout = time.Nanosecond
	for i := 0; i < 20; i++ {
		_, err := r.Run(rl, Input{URL: "https://a/", Method: "GET", Headers: http.Header{}})
		if err == nil {
			t.Fatalf("iter %d: expected timeout error", i)
		}
	}
}

func TestHTTPClientTransparentDecompressionWithAcceptEncoding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gzip":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			_, _ = zw.Write([]byte(`{"ok":true,"msg":"中文响应"}`))
			_ = zw.Close()
		case "/deflate":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "deflate")
			zw := zlib.NewWriter(w)
			_, _ = zw.Write([]byte(`{"ok":true,"enc":"deflate"}`))
			_ = zw.Close()
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	r := testRunner(t)
	code := `
$httpClient.get({url: "` + srv.URL + `/gzip", headers: {"Accept-Encoding": "gzip, br"}}, (err, resp, data) => {
  if (err) { $done({body: "err1:" + err}); return; }
  const j1 = JSON.parse(data);
  $httpClient.get({url: "` + srv.URL + `/deflate", headers: {"accept-encoding": "deflate"}}, (err2, resp2, data2) => {
    if (err2) { $done({body: "err2:" + err2}); return; }
    const j2 = JSON.parse(data2);
    $done({body: j1.msg + "|" + j2.enc + "|" + (resp2.headers["content-encoding"] || "none")});
  });
});
`
	res, err := r.Run(rule(t, "^https://a", "gz-http", "response", code, true), Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{}, RespBody: []byte("{}"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(res.Body), "中文响应|deflate|none"; got != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
}

func TestDoneZeroCopyUint8ArraySubarrayAndEdgeCases(t *testing.T) {
	r := testRunner(t)

	// Uint8Array.subarray with non-zero byteOffset must return exact slice bytes.
	binRule, err := rewrite.NewScriptRule("^https://a", "bin", "response", "t", true, true, 5, 0, nil, `
const full = new Uint8Array([10, 20, 30, 40, 50, 60, 70]);
const sub = full.subarray(2, 6);
$done({ body: sub });
`)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Run(binRule, Input{
		URL: "https://a/", Method: "POST", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{}, RespBody: []byte{1, 2, 3},
	})
	if err != nil || res.Kind != ResultMutate || !res.BodySet {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if !bytes.Equal(res.Body, []byte{30, 40, 50, 60}) {
		t.Fatalf("subarray body = %v, want [30 40 50 60]", res.Body)
	}

	// Non-object / array primitives treated as noop.
	for _, expr := range []string{`$done("str")`, `$done([1, 2])`, `$done(null)`, `$done({})`} {
		res, err := r.Run(rule(t, "^https://a", "noop", "request", expr, false), Input{URL: "https://a/", Method: "GET", Headers: http.Header{}})
		if err != nil || res.Kind != ResultNoop {
			t.Fatalf("%s: got %+v err=%v, want ResultNoop", expr, res, err)
		}
	}

	// Empty string body must still set BodySet=true.
	res, err = r.Run(rule(t, "^https://a", "empty", "response", `$done({body: ""})`, true), Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{}, RespBody: []byte("abc"),
	})
	if err != nil || !res.BodySet || len(res.Body) != 0 {
		t.Fatalf("empty body: res=%+v err=%v", res, err)
	}
}

type levelCaptureHandler struct {
	captureHandler
	minLevel slog.Level
}

func (h *levelCaptureHandler) Enabled(_ context.Context, l slog.Level) bool {
	return l >= h.minLevel
}

func TestConsoleLevelGating(t *testing.T) {
	ch := &levelCaptureHandler{minLevel: slog.LevelWarn}
	r, err := NewRunner(t.TempDir(), "", "test", true, slog.New(ch))
	if err != nil {
		t.Fatal(err)
	}
	code := `
console.debug("skip-debug");
console.log("skip-info");
console.info("skip-info2");
console.warn("keep-warn");
console.error("keep-error");
$done({});
`
	if _, err := r.Run(rule(t, "^https://a", "lvl", "request", code, false), Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
	}); err != nil {
		t.Fatal(err)
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if len(ch.entries) != 2 || ch.entries[0].log != "keep-warn" || ch.entries[1].log != "keep-error" {
		t.Fatalf("entries = %+v, want only warn and error", ch.entries)
	}
}

func TestPrecompilePrunesStaleEntries(t *testing.T) {
	r := testRunner(t)
	r1 := rule(t, "^https://a", "s1", "request", `$done({url: "https://1"})`, false)
	r2 := rule(t, "^https://b", "s2", "request", `$done({url: "https://2"})`, false)
	r.Precompile([]*rewrite.ScriptRule{r1, r2})
	if _, ok := r.progCache.Load(r1.Code); !ok {
		t.Fatal("r1 not precompiled")
	}
	if _, ok := r.progCache.Load(r2.Code); !ok {
		t.Fatal("r2 not precompiled")
	}
	r.Precompile([]*rewrite.ScriptRule{r2})
	if _, ok := r.progCache.Load(r1.Code); ok {
		t.Fatal("stale r1 was not pruned")
	}
	if _, ok := r.progCache.Load(r2.Code); !ok {
		t.Fatal("active r2 was pruned")
	}
}

func TestBinaryModeBodyBytesAndJSONDecode(t *testing.T) {
	r := testRunner(t)

	// WeatherKit v3 JSON response under binary-mode: true reads $response.bodyBytes,
	// decodes UTF-8 JSON, clears bodyBytes, and sets string body.
	code := `
if (!($response.body instanceof Uint8Array)) throw new Error("body not Uint8Array");
if (!($response.bodyBytes instanceof Uint8Array)) throw new Error("bodyBytes not Uint8Array");
const raw = new TextDecoder("utf-8", {fatal: true}).decode(new Uint8Array($response.bodyBytes));
const obj = JSON.parse(raw);
obj.provider = "ColorfulClouds";
$response.bodyBytes = undefined;
$response.body = JSON.stringify(obj);
$done($response);
`
	binRule, err := rewrite.NewScriptRule("^https://a", "wk3-json", "response", "t", true, true, 5, 0, nil, code)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Run(binRule, Input{
		URL: "https://a/api/v3/weather/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200,
		RespHeaders: http.Header{"Content-Type": []string{"application/json"}},
		RespBody:    []byte(`{"provider":"Apple"}`),
	})
	if err != nil || res.Kind != ResultMutate || !res.BodySet {
		t.Fatalf("wk3-json: res=%+v err=%v", res, err)
	}
	if string(res.Body) != `{"provider":"ColorfulClouds"}` {
		t.Fatalf("wk3-json body = %q", string(res.Body))
	}

	// $done({ bodyBytes }) fallback when body is omitted.
	codeQX := `$done({ bodyBytes: new Uint8Array([1, 2, 3, 4]) });`
	qxRule, err := rewrite.NewScriptRule("^https://a", "qx-bytes", "response", "t", true, true, 5, 0, nil, codeQX)
	if err != nil {
		t.Fatal(err)
	}
	res, err = r.Run(qxRule, Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{}, RespBody: []byte{9},
	})
	if err != nil || !res.BodySet || !bytes.Equal(res.Body, []byte{1, 2, 3, 4}) {
		t.Fatalf("qx-bytes: res=%+v err=%v", res, err)
	}
}

func TestStructuredArgumentNativeJS(t *testing.T) {
	r := testRunner(t)
	arg := map[string]any{
		"DataSets":         []any{"airQuality", "currentWeather"},
		"Weather.Provider": "ColorfulClouds",
		"Flag":             true,
		"Nested":           map[string]any{"Mode": "Scale"},
	}
	code := `
if (Object.getPrototypeOf($argument) !== Object.prototype) throw new Error("arg proto");
if (!Array.isArray($argument.DataSets)) throw new Error("DataSets not Array");
if ($argument.DataSets.length !== 2 || $argument.DataSets[0] !== "airQuality") throw new Error("DataSets values");
if (Object.getPrototypeOf($argument.Nested) !== Object.prototype) throw new Error("nested proto");
$done({ body: JSON.stringify($argument) });
`
	sr, err := rewrite.NewScriptRule("^https://a", "arg-obj", "response", "t", false, false, 5, 0, arg, code)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Run(sr, Input{
		URL: "https://a/", Method: "GET", Headers: http.Header{},
		HasResponse: true, Status: 200, RespHeaders: http.Header{},
	})
	if err != nil || res.Kind != ResultMutate {
		t.Fatalf("structured arg: res=%+v err=%v", res, err)
	}
	if !strings.Contains(string(res.Body), `"Weather.Provider":"ColorfulClouds"`) {
		t.Fatalf("body = %q", string(res.Body))
	}
}
