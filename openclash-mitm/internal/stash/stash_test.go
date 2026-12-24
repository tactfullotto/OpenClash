package stash

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vernesong/OpenClash/openclash-mitm/internal/rewrite"
	"github.com/vernesong/OpenClash/openclash-mitm/internal/script"
)

func TestLoadWeatherKit(t *testing.T) {
	o, err := Load("testdata/iRingo.WeatherKit.stoverride")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(o.DisplayName(), "WeatherKit") {
		t.Errorf("name = %q", o.DisplayName())
	}
	if len(o.HTTP.MITM) != 1 || o.HTTP.MITM[0] != "weatherkit.apple.com" {
		t.Errorf("mitm = %v", o.HTTP.MITM)
	}
	if len(o.HTTP.Script) != 5 || !o.HTTP.Script[4].BinaryMode {
		t.Errorf("scripts = %+v", o.HTTP.Script)
	}
	if len(o.Rules) != 4 {
		t.Errorf("rules = %v", o.Rules)
	}
	if len(o.ScriptProviders) != 4 {
		t.Errorf("script-providers = %d", len(o.ScriptProviders))
	}

	// Without network downloads, remote script providers are skipped with warnings.
	e, warns := Compile([]*Override{o}, []string{"extra.example.com"}, nil)
	if !e.Hosts.Match("weatherkit.apple.com", 443) || !e.Hosts.Match("extra.example.com", 443) {
		t.Error("mitm hosts not compiled")
	}
	if len(e.Scripts) != 0 {
		t.Errorf("expected no scripts without loader downloads, got %d", len(e.Scripts))
	}
	if len(warns) < 5 {
		t.Errorf("warnings = %v", warns)
	}
}

func TestCompileScriptPayload(t *testing.T) {
	o, err := Parse("inline", []byte(`
name: demo
http:
  mitm:
    - "api.demo.com"
  script:
    - match: ^https://api\.demo\.com/x
      name: demo-script
      type: response
      require-body: true
script-providers:
  demo-script:
    payload: |
      $done({body: '{"ok":true}'});
`))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	loader, err := script.NewLoader(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, warns := Compile([]*Override{o}, nil, &CompileOptions{Loader: loader})
	if len(warns) != 0 {
		t.Fatalf("warnings: %v", warns)
	}
	if len(e.Scripts) != 1 || e.Scripts[0].Name != "demo-script" {
		t.Fatalf("scripts = %+v", e.Scripts)
	}
	if !e.HasScripts(rewrite.PhaseResponse, "https://api.demo.com/x") {
		t.Error("script should match")
	}
}

func TestCompileRewrites(t *testing.T) {
	o, err := Parse("inline", []byte(`
name: demo
http:
  mitm:
    - "*.demo.com"
    - "*.demo.com"
  url-rewrite:
    - ^https://ad\.demo\.com - reject
    - ^https://bad - unknown-action
  header-rewrite:
    - ^https://api\.demo\.com request-add X-A 1
  body-rewrite:
    - ^https://api\.demo\.com response-jq '.vip = true'
`))
	if err != nil {
		t.Fatal(err)
	}
	e, warns := Compile([]*Override{o}, nil, nil)
	if len(e.URL) != 1 || len(e.Header) != 1 || len(e.Body) != 1 {
		t.Errorf("compiled url=%d header=%d body=%d", len(e.URL), len(e.Header), len(e.Body))
	}
	if len(warns) != 1 || !strings.Contains(warns[0].Msg, "url-rewrite skipped") {
		t.Errorf("warnings = %v", warns)
	}
	if got := MITMHosts([]*Override{o}, nil); len(got) != 1 {
		t.Errorf("hosts not de-duplicated: %v", got)
	}
}

func TestResolveScriptNilLoaderRejectsPath(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "local.js")
	if err := os.WriteFile(secretFile, []byte("$done({body:'from-disk'});"), 0o644); err != nil {
		t.Fatal(err)
	}
	o, err := Parse("nil-loader", []byte(`
name: nil-loader
http:
  script:
    - match: ^https://api\.demo\.com/path
      name: path-script
      type: response
    - match: ^https://api\.demo\.com/inline
      name: inline-script
      type: response
script-providers:
  path-script:
    path: `+secretFile+`
  inline-script:
    payload: "$done({});"
`))
	if err != nil {
		t.Fatal(err)
	}
	e, warns := Compile([]*Override{o}, nil, nil)
	if len(e.Scripts) != 1 || e.Scripts[0].Name != "inline-script" {
		t.Fatalf("expected only inline-script compiled, got %+v", e.Scripts)
	}
	if len(warns) != 1 || !strings.Contains(warns[0].Msg, "script loader not configured") {
		t.Fatalf("expected 'script loader not configured' warning, got %v", warns)
	}
}

func TestNativeArgumentsAndMock(t *testing.T) {
	o, err := Parse("native-args", []byte(`
name: BiliTest
arguments-version: 1
arguments:
  Storage:
    type: select
    default: Argument
  Splash:
    type: switch
    default: true
  Feed_Vertical:
    type: switch
    default: false
  BlockUid:
    type: input
    default: 0
http:
  mitm:
    - "grpc.biliapi.net"
    - "api.vc.bilibili.com"
  mock:
    - match: '^https?://grpc\.biliapi\.net/bilibili\.app\.interface\.v1\.Search/DefaultWords$'
      base64: AAAAAAA=
      status-code: 200
      headers:
        Content-Type: application/grpc
        grpc-status: '0'
    - match: '^https?://api\.vc\.bilibili\.com/search_svr/v\d/Search/recommend_words'
      status-code: 200
      headers:
        Content-Type: 'application/json; charset=utf-8'
      text: '{}'
  script:
    - match: '^https://app\.bilibili\.com/x/v2/splash/list'
      name: bili-resp
      type: response
      require-body: true
      argument: 'Storage=${args.Storage}&Splash=${args.Splash}&Feed.Vertical=${args.Feed_Vertical}&Uid=${args.BlockUid}&Keep=${args.Unknown}'
    - match: '^https://app\.bilibili\.com/x/map'
      name: bili-resp
      type: response
      argument:
        enabled: '${args.Splash}'
        mode: '${args.Storage}'
script-providers:
  bili-resp:
    payload: "$done({});"
`))
	if err != nil {
		t.Fatal(err)
	}
	e, warns := Compile([]*Override{o}, nil, nil)
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	if len(e.Mocks) != 2 {
		t.Fatalf("mocks = %d, want 2", len(e.Mocks))
	}
	m0 := e.MatchMock("https://grpc.biliapi.net/bilibili.app.interface.v1.Search/DefaultWords")
	if m0 == nil || len(m0.Body) != 5 || m0.Headers.Get("Grpc-Status") != "0" {
		t.Fatalf("grpc mock = %+v", m0)
	}
	m1 := e.MatchMock("https://api.vc.bilibili.com/search_svr/v0/Search/recommend_words")
	if m1 == nil || string(m1.Body) != "{}" {
		t.Fatalf("json mock = %+v", m1)
	}
	if len(e.Scripts) != 2 {
		t.Fatalf("scripts = %d, want 2", len(e.Scripts))
	}
	wantStr := "Storage=Argument&Splash=true&Feed.Vertical=false&Uid=0&Keep=${args.Unknown}"
	if got, _ := e.Scripts[0].Argument.(string); got != wantStr {
		t.Errorf("expanded argument string = %q, want %q", got, wantStr)
	}
	gotMap, ok := e.Scripts[1].Argument.(map[string]any)
	if !ok || gotMap["enabled"] != true || gotMap["mode"] != "Argument" {
		t.Errorf("expanded argument map = %#v", e.Scripts[1].Argument)
	}
}

func TestGlobalArgumentsInBodyRewriteAndHTTPRules(t *testing.T) {
	o, err := Parse("stash37", []byte(`
name: Stash37
arguments-version: 1
arguments:
  clean_ads:
    type: switch
    default: true
  domain_policy:
    type: select
    default: REJECT-DROP
rules:
  - 'AND,((URL-REGEX,^http://.+/amdc/mobileDispatch),(USER-AGENT,Cainiao4iPhone*)),REJECT,no-track'
  - 'DOMAIN,ad.example.com,${args.domain_policy},pre-matching'
http:
  mitm:
    - 'api.example.com'
  body-rewrite:
    - '^https://api\.example\.com/feed response-jq if (${args.clean_ads} and type == "object") then .ads = [] else . end'
`))
	if err != nil {
		t.Fatal(err)
	}
	e, warns := Compile([]*Override{o}, nil, nil)
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	if len(e.Body) != 1 || len(e.HTTPRules) != 1 {
		t.Fatalf("compiled body=%d http-rules=%d, want 1, 1", len(e.Body), len(e.HTTPRules))
	}
	out, applied, errs := e.ApplyBody(rewrite.PhaseResponse, "https://api.example.com/feed", []byte(`{"ads":[1,2],"ok":true}`))
	if len(errs) != 0 || len(applied) != 1 || string(out) != `{"ads":[],"ok":true}` {
		t.Fatalf("body-rewrite out=%s applied=%v errs=%v", out, applied, errs)
	}
	if e.MatchHTTPRule("http://amdc.m.taobao.com/amdc/mobileDispatch", "Cainiao4iPhone/8.11") == nil {
		t.Fatal("expected HTTP rule match")
	}
}
