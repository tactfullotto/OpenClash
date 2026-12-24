package clashpatch

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/vernesong/OpenClash/openclash-mitm/internal/stash"
)

const baseConfig = `mixed-port: 7890
proxies:
  - &hk {name: HK, type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: x}
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK, DIRECT]
rule-providers:
  existing:
    type: http
    behavior: domain
    url: https://example.com/existing.yaml
rules:
  - DOMAIN-SUFFIX,apple.com,Proxy
  - MATCH,DIRECT
`

type patched struct {
	Proxies       []map[string]any          `yaml:"proxies"`
	Listeners     []map[string]any          `yaml:"listeners"`
	RuleProviders map[string]map[string]any `yaml:"rule-providers"`
	Hosts         map[string]any            `yaml:"hosts"`
	Sniffer       map[string]any            `yaml:"sniffer"`
	DNS           map[string]any            `yaml:"dns"`
	Rules         []string                  `yaml:"rules"`
}

func run(t *testing.T, config string, overrides []*stash.Override, opts Options) (patched, *Result, []byte) {
	t.Helper()
	out, res, err := Patch([]byte(config), overrides, opts)
	if err != nil {
		t.Fatal(err)
	}
	var p patched
	if err := yaml.Unmarshal(out, &p); err != nil {
		t.Fatalf("patched config is invalid: %v\n%s", err, out)
	}
	return p, res, out
}

func weatherKit(t *testing.T) *stash.Override {
	o, err := stash.Load("../stash/testdata/iRingo.WeatherKit.stoverride")
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestPatchWeatherKitAllClients(t *testing.T) {
	p, res, _ := run(t, baseConfig, []*stash.Override{weatherKit(t)}, Options{EnginePort: 7899, OutPort: 7898, BlockQUIC: true})
	want := []string{
		"DOMAIN,weather-analytics-events.apple.com,REJECT-DROP",
		"DOMAIN-SUFFIX,tthr.apple.com,REJECT-DROP",
		"DOMAIN,tether.edge.apple,REJECT-DROP",
		"AND,((OR,((IP-ASN,714,no-resolve),(IP-ASN,6185,no-resolve))),(AND,((NETWORK,UDP),(DST-PORT,443)))),REJECT-DROP",
		"AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN,weatherkit.apple.com)),REJECT",
		"AND,((NETWORK,TCP),(DOMAIN,weatherkit.apple.com),(NOT,((IN-NAME,openclash-mitm-out)))),OpenClash-MITM",
		"DOMAIN-SUFFIX,apple.com,Proxy",
		"MATCH,DIRECT",
	}
	if strings.Join(p.Rules, "\n") != strings.Join(want, "\n") {
		t.Errorf("rules:\n%s\nwant:\n%s", strings.Join(p.Rules, "\n"), strings.Join(want, "\n"))
	}
	if res.Hosts != 1 || res.Rules != 6 {
		t.Errorf("result = %+v", res)
	}
	last := p.Proxies[len(p.Proxies)-1]
	if last["name"] != ProxyName || last["type"] != "http" || last["port"] != 7899 {
		t.Errorf("proxy = %v", last)
	}
	if len(p.Listeners) != 1 || p.Listeners[0]["name"] != ListenerName || p.Listeners[0]["port"] != 7898 || p.Listeners[0]["listen"] != "127.0.0.1" {
		t.Errorf("listeners = %v", p.Listeners)
	}
}

func TestPatchScopedToClients(t *testing.T) {
	p, _, _ := run(t, baseConfig, []*stash.Override{weatherKit(t)}, Options{
		EnginePort: 7899, OutPort: 7898, SourceCIDRs: []string{"192.168.1.20", "192.168.1.128/25"},
	})
	src := "(OR,((SRC-IP-CIDR,192.168.1.20/32),(SRC-IP-CIDR,192.168.1.128/25)))"
	if p.Rules[0] != "AND,((DOMAIN,weather-analytics-events.apple.com),"+src+"),REJECT-DROP" {
		t.Errorf("override rule not scoped: %s", p.Rules[0])
	}
	route := p.Rules[4]
	if route != "AND,((NETWORK,TCP),(DOMAIN,weatherkit.apple.com),"+src+",(NOT,((IN-NAME,openclash-mitm-out)))),OpenClash-MITM" {
		t.Errorf("route = %s", route)
	}
	for _, r := range p.Rules {
		if strings.HasPrefix(r, "AND,((NETWORK,UDP)") {
			t.Errorf("QUIC rule present although BlockQUIC is false: %s", r)
		}
	}
}

func TestPatchValidatesOverrideRules(t *testing.T) {
	o, err := stash.Parse("inline", []byte(`
name: demo
http:
  mitm: ["*.demo.com", "-skip.demo.com", "api-?.demo.net", "10.0.0.1:8443"]
  force-http-engine: ["plain.demo.org:80"]
rules:
  - DOMAIN,a.com,Proxy
  - DOMAIN,b.com,NoSuchGroup
  - RULE-SET,stash-set,REJECT
  - RULE-SET,missing-set,REJECT
  - URL-REGEX,^http://x,REJECT
  - PROTOCOL,STUN,REJECT
  - DEST-PORT,8080,DIRECT
  - IP-CIDR,1.1.1.1/32,REJECT,no-resolve
  - MATCH,Proxy
rule-providers:
  stash-set:
    behavior: domain
    url: https://example.com/set.list
  existing:
    behavior: classical
    url: https://example.com/overridden.yaml
`))
	if err != nil {
		t.Fatal(err)
	}
	p, res, _ := run(t, baseConfig, []*stash.Override{o}, Options{EnginePort: 1, OutPort: 2, SourceCIDRs: []string{"192.168.1.2"}})
	src := "(SRC-IP-CIDR,192.168.1.2/32)"
	want := []string{
		"AND,((DOMAIN,a.com)," + src + "),Proxy",
		"AND,((RULE-SET,stash-set)," + src + "),REJECT",
		"AND,((DST-PORT,8080)," + src + "),DIRECT",
		"AND,((IP-CIDR,1.1.1.1/32,no-resolve)," + src + "),REJECT",
	}
	for i, w := range want {
		if p.Rules[i] != w {
			t.Errorf("rule %d = %s, want %s", i, p.Rules[i], w)
		}
	}
	if len(res.Warnings) != 5 {
		t.Errorf("warnings = %v", res.Warnings)
	}
	route := p.Rules[len(want)]
	for _, part := range []string{"(NETWORK,TCP)", "(DOMAIN-SUFFIX,demo.com)", `(DOMAIN-REGEX,^api-.\.demo\.net$)`, "(IP-CIDR,10.0.0.1/32,no-resolve)", "(DOMAIN,plain.demo.org)"} {
		if !strings.Contains(route, part) {
			t.Errorf("route %s missing %s", route, part)
		}
	}
	if strings.Contains(route, "skip.demo.com") {
		t.Errorf("excluded host leaked into route: %s", route)
	}
	sp := p.RuleProviders["stash-set"]
	if sp["type"] != "http" || sp["format"] != "text" || sp["behavior"] != "domain" || sp["interval"] != 86400 || sp["path"] != "./rule_provider/stash-set.list" {
		t.Errorf("converted provider = %v", sp)
	}
	if p.RuleProviders["existing"]["url"] != "https://example.com/existing.yaml" {
		t.Error("existing provider must not be replaced")
	}
}

func TestConvertProviderExtensionlessDefaultsToTextAndPath(t *testing.T) {
	o, err := stash.Parse("rp", []byte(`
name: rp
rules:
  - RULE-SET,noext,REJECT
  - RULE-SET,ymlext,REJECT
  - RULE-SET,mrsext,REJECT
rule-providers:
  noext:
    behavior: classical
    url: https://example.com/api/rules/adblock
  ymlext:
    behavior: domain
    url: https://example.com/rules.yaml
  mrsext:
    behavior: domain
    url: https://example.com/rules.mrs
`))
	if err != nil {
		t.Fatal(err)
	}
	p, _, _ := run(t, baseConfig, []*stash.Override{o}, Options{EnginePort: 7899, OutPort: 7898})
	if got := p.RuleProviders["noext"]; got["format"] != "text" || got["path"] != "./rule_provider/noext.list" {
		t.Errorf("noext provider = %v", got)
	}
	if got := p.RuleProviders["ymlext"]; got["format"] != "yaml" || got["path"] != "./rule_provider/ymlext.yaml" {
		t.Errorf("ymlext provider = %v", got)
	}
	if got := p.RuleProviders["mrsext"]; got["format"] != "mrs" || got["path"] != "./rule_provider/mrsext.mrs" {
		t.Errorf("mrsext provider = %v", got)
	}
}

func TestPatchIsIdempotentAndKeepsAnchors(t *testing.T) {
	extra, err := stash.Parse("extra", []byte(`
name: extra
http:
  force-http-engine:
    - boxjs.com
rules:
  - RULE-SET,extra-set,REJECT
rule-providers:
  extra-set:
    behavior: domain
    url: https://example.com/extra.list
`))
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{EnginePort: 7899, OutPort: 7898, BlockQUIC: true}
	p1, _, once := run(t, baseConfig, []*stash.Override{weatherKit(t), extra}, opts)
	if p1.RuleProviders["extra-set"] == nil {
		t.Fatalf("expected extra-set provider in first patch:\n%s", once)
	}
	if p1.Hosts["boxjs.com"] != mitmDNSHost {
		t.Fatalf("expected boxjs.com=%s host in first patch, got %v:\n%s", mitmDNSHost, p1.Hosts, once)
	}
	pRepeat, _, _ := run(t, string(once), []*stash.Override{weatherKit(t), extra}, opts)
	if len(pRepeat.Rules) != len(p1.Rules) {
		t.Fatalf("repeated patch duplicated rules: got %d, want %d", len(pRepeat.Rules), len(p1.Rules))
	}
	p, _, twice := run(t, string(once), nil, opts)
	if strings.Count(string(twice), "IN-NAME,openclash-mitm-out") != 0 {
		t.Errorf("stale route rule kept:\n%s", twice)
	}
	wantBaseRules := []string{"DOMAIN-SUFFIX,apple.com,Proxy", "MATCH,DIRECT"}
	if strings.Join(p.Rules, "\n") != strings.Join(wantBaseRules, "\n") {
		t.Errorf("stale override or QUIC rules kept:\n%s\nwant:\n%s", strings.Join(p.Rules, "\n"), strings.Join(wantBaseRules, "\n"))
	}
	if p.RuleProviders["extra-set"] != nil {
		t.Errorf("stale injected rule-provider kept:\n%s", twice)
	}
	if p.RuleProviders["existing"] == nil {
		t.Errorf("pre-existing rule-provider was removed:\n%s", twice)
	}
	if len(p.Hosts) != 0 || strings.Contains(string(twice), mitmDNSHost) || strings.Contains(string(twice), "hosts:") {
		t.Errorf("stale %s host kept:\n%s", mitmDNSHost, twice)
	}
	for _, px := range p.Proxies {
		if px["name"] == ProxyName {
			t.Error("stale MITM proxy kept")
		}
	}
	if p.Listeners != nil {
		t.Errorf("stale listener kept: %v", p.Listeners)
	}
	if !strings.Contains(string(once), "&hk") {
		t.Error("YAML anchors were dropped")
	}

	// Also verify rule-providers key is deleted when empty, and pre-existing user hosts are preserved.
	minimalCfg := "proxies: []\nhosts:\n  my.local: 192.168.1.1\nrules:\n  - MATCH,DIRECT\n"
	_, _, minOnce := run(t, minimalCfg, []*stash.Override{extra}, opts)
	pMin, _, minTwice := run(t, string(minOnce), nil, opts)
	if strings.Contains(string(minTwice), "rule-providers:") {
		t.Errorf("empty rule-providers key was not deleted:\n%s", minTwice)
	}
	if pMin.Hosts["my.local"] != "192.168.1.1" || pMin.Hosts["boxjs.com"] != nil {
		t.Errorf("hosts after clean = %v, want only my.local=192.168.1.1", pMin.Hosts)
	}
}

func TestPatchNoHosts(t *testing.T) {
	p, res, _ := run(t, "rules:\n  - MATCH,DIRECT\n", nil, Options{EnginePort: 1, OutPort: 2, BlockQUIC: true})
	if res.Hosts != 0 || len(p.Rules) != 1 || p.Listeners != nil {
		t.Errorf("unexpected patch without hosts: %+v %+v", res, p)
	}
}

func TestParseTopRuleRoundTrip(t *testing.T) {
	for _, r := range []string{
		"DOMAIN,a.com,DIRECT",
		"IP-CIDR,1.1.1.1/32,REJECT,no-resolve",
		"AND,((OR,((IP-ASN,714,no-resolve),(IP-ASN,6185,no-resolve))),(NETWORK,UDP)),REJECT-DROP",
		"NOT,((DOMAIN,a.com)),Proxy",
		"MATCH,DIRECT",
	} {
		e, policy, err := parseTopRule(r)
		if err != nil {
			t.Fatalf("%s: %v", r, err)
		}
		if got := e.top(policy); got != r {
			t.Errorf("round trip %s -> %s", r, got)
		}
	}
	for _, bad := range []string{"DOMAIN", "AND,((DOMAIN,a.com),DIRECT", "AND,(),DIRECT"} {
		if _, _, err := parseTopRule(bad); err == nil {
			t.Errorf("%s: expected error", bad)
		}
	}
}

func TestInvalidSource(t *testing.T) {
	if _, _, err := Patch([]byte("rules: []\n"), nil, Options{SourceCIDRs: []string{"not-an-ip"}}); err == nil {
		t.Error("expected error for invalid source")
	}
}

func TestPatchEnablesSnifferAndQUICAndRestoresOnDisable(t *testing.T) {
	o, err := stash.Parse("bili", []byte(`
http:
  mitm:
    - grpc.biliapi.net
`))
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{EnginePort: 7899, OutPort: 7898, BlockQUIC: true}

	// Case 1: OpenClash default config with sniffer.enable=false and only HTTP+TLS (no QUIC).
	existingSnifferCfg := `mixed-port: 7893
sniffer:
  enable: false
  force-dns-mapping: true
  parse-pure-ip: false
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
rules:
  - MATCH,DIRECT
`
	p1, _, out1 := run(t, existingSnifferCfg, []*stash.Override{o}, opts)
	if p1.Sniffer["enable"] != true || p1.Sniffer["parse-pure-ip"] != true || p1.Sniffer["force-dns-mapping"] != true {
		t.Fatalf("sniffer not enabled: %+v\n%s", p1.Sniffer, out1)
	}
	sniffMap, ok := p1.Sniffer["sniff"].(map[string]any)
	if !ok || sniffMap["QUIC"] == nil || sniffMap["TLS"] == nil || sniffMap["HTTP"] == nil {
		t.Fatalf("sniffer.sniff missing QUIC/TLS/HTTP: %+v\n%s", p1.Sniffer["sniff"], out1)
	}
	// Re-patching with the same override must be idempotent.
	_, _, out1b := run(t, string(out1), []*stash.Override{o}, opts)
	if string(out1) != string(out1b) {
		t.Fatalf("sniffer patch not idempotent:\n---1---\n%s\n---2---\n%s", out1, out1b)
	}
	// Re-patching with no overrides restores enable=false, parse-pure-ip=false, and removes QUIC while keeping HTTP+TLS.
	pRestored, _, outRestored := run(t, string(out1), nil, opts)
	if pRestored.Sniffer["enable"] != false || pRestored.Sniffer["parse-pure-ip"] != false || pRestored.Sniffer["force-dns-mapping"] != true {
		t.Fatalf("sniffer not restored cleanly: %+v\n%s", pRestored.Sniffer, outRestored)
	}
	restoredSniff, ok := pRestored.Sniffer["sniff"].(map[string]any)
	if !ok || restoredSniff["QUIC"] != nil || restoredSniff["TLS"] == nil || restoredSniff["HTTP"] == nil {
		t.Fatalf("sniffer.sniff not restored cleanly: %+v\n%s", pRestored.Sniffer["sniff"], outRestored)
	}

	// Case 2: Config with no sniffer block at all -> created on patch, removed on disable.
	noSnifferCfg := "rules:\n  - MATCH,DIRECT\n"
	p2, _, out2 := run(t, noSnifferCfg, []*stash.Override{o}, opts)
	if p2.Sniffer["enable"] != true || p2.Sniffer["parse-pure-ip"] != true {
		t.Fatalf("created sniffer invalid: %+v\n%s", p2.Sniffer, out2)
	}
	sniffMap2, ok := p2.Sniffer["sniff"].(map[string]any)
	if !ok || sniffMap2["QUIC"] == nil || sniffMap2["TLS"] == nil || sniffMap2["HTTP"] == nil {
		t.Fatalf("created sniffer.sniff invalid: %+v\n%s", p2.Sniffer["sniff"], out2)
	}
	pRemoved, _, outRemoved := run(t, string(out2), nil, opts)
	if pRemoved.Sniffer != nil || strings.Contains(string(outRemoved), "sniffer:") {
		t.Fatalf("sniffer block not removed on disable:\n%s", outRemoved)
	}
}

func TestPatchWhitelistFakeIPFilterInjectsAndRestores(t *testing.T) {
	o, err := stash.Parse("bili", []byte(`
http:
  mitm:
    - grpc.biliapi.net
    - "*.demo.com"
    - 10.0.0.1:443
    - -skip.demo.com
`))
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{EnginePort: 7899, OutPort: 7898, BlockQUIC: true}

	whitelistCfg := `dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter-mode: whitelist
  fake-ip-filter:
    - "+.bilibili.com"
rules:
  - MATCH,DIRECT
`
	p1, _, out1 := run(t, whitelistCfg, []*stash.Override{o}, opts)
	filter1, ok := p1.DNS["fake-ip-filter"].([]any)
	if !ok || len(filter1) != 3 {
		t.Fatalf("whitelist fake-ip-filter = %v (want 3 entries)\n%s", p1.DNS["fake-ip-filter"], out1)
	}
	got1 := []string{filter1[0].(string), filter1[1].(string), filter1[2].(string)}
	want1 := []string{"+.bilibili.com", "grpc.biliapi.net", "+.demo.com"}
	if strings.Join(got1, ",") != strings.Join(want1, ",") {
		t.Fatalf("whitelist fake-ip-filter = %v, want %v", got1, want1)
	}
	// Idempotent on re-patch.
	_, _, out1b := run(t, string(out1), []*stash.Override{o}, opts)
	if string(out1) != string(out1b) {
		t.Fatalf("whitelist fake-ip-filter patch not idempotent:\n---1---\n%s\n---2---\n%s", out1, out1b)
	}
	// Cleanly restored on disable while keeping user entry.
	pRestored, _, outRestored := run(t, string(out1), nil, opts)
	filterR, ok := pRestored.DNS["fake-ip-filter"].([]any)
	if !ok || len(filterR) != 1 || filterR[0].(string) != "+.bilibili.com" {
		t.Fatalf("whitelist fake-ip-filter not restored: %v\n%s", pRestored.DNS["fake-ip-filter"], outRestored)
	}

	// Blacklist mode must NOT be touched.
	blacklistCfg := `dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-filter-mode: blacklist
  fake-ip-filter:
    - "*.lan"
rules:
  - MATCH,DIRECT
`
	pBlack, _, _ := run(t, blacklistCfg, []*stash.Override{o}, opts)
	filterB, ok := pBlack.DNS["fake-ip-filter"].([]any)
	if !ok || len(filterB) != 1 || filterB[0].(string) != "*.lan" {
		t.Fatalf("blacklist fake-ip-filter was modified: %v", pBlack.DNS["fake-ip-filter"])
	}
}

func TestPatchStash37ArgsParamsAndRealForceHTTPEngine(t *testing.T) {
	o, err := stash.Parse("cainiao", []byte(`
name: CaiNiao
arguments-version: 1
arguments:
  ad_sdk_policy:
    type: select
    default: REJECT-DROP
rules:
  - 'DOMAIN,adashx.m.taobao.com,${args.ad_sdk_policy},pre-matching'
  - 'DOMAIN-SUFFIX,gdt.qq.com,${args.ad_sdk_policy},no-track'
  - 'AND,((DOMAIN-SUFFIX,cainiao.com),(PROTOCOL,QUIC)),REJECT,no-track'
  - 'AND,((NOT,((DOMAIN-REGEX,.))),(IP-CIDR,203.119.204.170/32,no-resolve)),REJECT,no-track'
http:
  force-http-engine:
    - 'amdc.m.taobao.com:80'
    - '119.29.29.98:80'
  mitm:
    - 'netflow-mtop.cainiao.com'
`))
	if err != nil {
		t.Fatal(err)
	}
	p, res, out := run(t, baseConfig, []*stash.Override{o}, Options{
		EnginePort:  7899,
		OutPort:     7898,
		SourceCIDRs: []string{"10.88.0.0/24"},
		BlockQUIC:   true,
	})
	if len(res.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v\n%s", res.Warnings, out)
	}
	wantPrefix := []string{
		"AND,((DOMAIN,adashx.m.taobao.com),(SRC-IP-CIDR,10.88.0.0/24)),REJECT-DROP",
		"AND,((DOMAIN-SUFFIX,gdt.qq.com),(SRC-IP-CIDR,10.88.0.0/24)),REJECT-DROP",
		"AND,((AND,((DOMAIN-SUFFIX,cainiao.com),(AND,((NETWORK,UDP),(DST-PORT,443))))),(SRC-IP-CIDR,10.88.0.0/24)),REJECT",
		"AND,((AND,((NOT,((DOMAIN-REGEX,.))),(IP-CIDR,203.119.204.170/32,no-resolve))),(SRC-IP-CIDR,10.88.0.0/24)),REJECT",
	}
	for i, w := range wantPrefix {
		if p.Rules[i] != w {
			t.Errorf("rule[%d] =\n  %s\nwant:\n  %s", i, p.Rules[i], w)
		}
	}
	// Real upstream force-http-engine hosts and IPs must NOT be pinned to 198.18.0.2 in hosts:.
	if len(p.Hosts) != 0 {
		t.Fatalf("hosts should be empty for real upstream force-http-engine, got %v", p.Hosts)
	}
}
