// Package clashpatch injects the MITM engine into a mihomo configuration.
package clashpatch

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/vernesong/OpenClash/openclash-mitm/internal/stash"
)

const (
	// ProxyName is the mihomo proxy that points at the MITM engine.
	ProxyName = "OpenClash-MITM"
	// ListenerName is the mihomo inbound the engine sends decrypted traffic
	// back through, so it is routed by the original rules.
	ListenerName = "openclash-mitm-out"
	// markerComment tags YAML nodes injected by Patch so re-patching is idempotent.
	markerComment = "openclash-mitm"
)

var builtinPolicies = map[string]bool{
	"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "PASS": true, "COMPATIBLE": true,
}

// Options describes what to inject.
type Options struct {
	EnginePort int
	OutPort    int
	// SourceCIDRs limits decryption and override rules to these LAN clients.
	// Empty means every client.
	SourceCIDRs []string
	// ExtraHosts are appended to the http.mitm lists of the overrides.
	ExtraHosts []string
	// BlockQUIC rejects UDP/443 to decrypted hosts so clients fall back to TCP.
	BlockQUIC bool
}

// Result summarises the patch for logging.
type Result struct {
	Hosts         int
	Rules         int
	RuleProviders int
	Warnings      []string
}

// PatchFile rewrites the mihomo config at path in place.
func PatchFile(path string, overrides []*stash.Override, opts Options) (*Result, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out, res, err := Patch(data, overrides, opts)
	if err != nil {
		return nil, err
	}
	tmp := path + ".mitm.tmp"
	if err := os.WriteFile(tmp, out, 0o644); err != nil {
		return nil, err
	}
	return res, os.Rename(tmp, path)
}

// Patch returns the patched mihomo config.
func Patch(config []byte, overrides []*stash.Override, opts Options) ([]byte, *Result, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(config, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse config: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("config is not a YAML mapping")
	}
	root := doc.Content[0]
	res := &Result{}
	warn := func(format string, a ...any) { res.Warnings = append(res.Warnings, fmt.Sprintf(format, a...)) }

	src, err := sourceExpr(opts.SourceCIDRs)
	if err != nil {
		return nil, nil, err
	}

	proxies := seqOf(root, "proxies")
	removeNamed(proxies, ProxyName)
	listeners := seqOf(root, "listeners")
	removeNamed(listeners, ListenerName)
	if rp := get(root, "rule-providers"); rp != nil && rp.Kind == yaml.MappingNode {
		kept := rp.Content[:0]
		for i := 0; i+1 < len(rp.Content); i += 2 {
			if hasMappingEntryMarker(rp.Content[i], rp.Content[i+1]) {
				continue
			}
			kept = append(kept, rp.Content[i], rp.Content[i+1])
		}
		rp.Content = kept
		if len(rp.Content) == 0 {
			deleteKey(root, "rule-providers")
		}
	}
	if h := get(root, "hosts"); h != nil && h.Kind == yaml.MappingNode {
		kept := h.Content[:0]
		for i := 0; i+1 < len(h.Content); i += 2 {
			if hasMappingEntryMarker(h.Content[i], h.Content[i+1]) || h.Content[i+1].Value == mitmDNSHost {
				continue
			}
			kept = append(kept, h.Content[i], h.Content[i+1])
		}
		h.Content = kept
		if len(h.Content) == 0 {
			deleteKey(root, "hosts")
		}
	}
	if r := get(root, "rules"); r != nil && r.Kind == yaml.SequenceNode {
		kept := r.Content[:0]
		for _, item := range r.Content {
			if hasMarker(item) || strings.Contains(item.Value, "IN-NAME,"+ListenerName) {
				continue
			}
			kept = append(kept, item)
		}
		r.Content = kept
	}
	cleanSniffer(root)
	cleanWhitelistFakeIP(root)

	policies := map[string]bool{ProxyName: true}
	for k := range builtinPolicies {
		policies[k] = true
	}
	for _, key := range []string{"proxies", "proxy-groups"} {
		if seq := get(root, key); seq != nil && seq.Kind == yaml.SequenceNode {
			for _, item := range seq.Content {
				if n := get(item, "name"); n != nil {
					policies[n.Value] = true
				}
			}
		}
	}

	providers := mapOf(root, "rule-providers")
	providerNames := map[string]bool{}
	for i := 0; i+1 < len(providers.Content); i += 2 {
		providerNames[providers.Content[i].Value] = true
	}
	for _, o := range overrides {
		for name, node := range o.RuleProviders {
			if providerNames[name] {
				continue
			}
			pn, err := convertProvider(name, node)
			if err != nil {
				warn("%s: rule-provider %s skipped: %v", o.DisplayName(), name, err)
				continue
			}
			k := scalar(name)
			k.LineComment = markerComment
			providers.Content = append(providers.Content, k, pn)
			providerNames[name] = true
			res.RuleProviders++
		}
	}
	if len(providers.Content) == 0 {
		deleteKey(root, "rule-providers")
	}

	var injected []string
	for _, o := range overrides {
		for _, raw := range o.Rules {
			expanded := o.ExpandString(raw)
			rule, err := convertOverrideRule(expanded, policies, providerNames, src)
			if err != nil {
				warn("%s: rule %q skipped: %v", o.DisplayName(), raw, err)
				continue
			}
			injected = append(injected, rule)
		}
	}

	hostList := stash.MITMHosts(overrides, opts.ExtraHosts)
	hostList = append(hostList, stash.ForceHTTPEngineHosts(overrides)...)
	hostExprs, hostWarns := hostMatchers(hostList)
	res.Warnings = append(res.Warnings, hostWarns...)
	res.Hosts = len(hostExprs)
	if len(hostExprs) > 0 {
		// Only pin force-http-engine hosts (e.g. boxjs.com). Pinning every
		// MITM hostname breaks overrides like WeatherKit that must still dial
		// the real origin after decryption.
		injectDNSHosts(root, stash.ForceHTTPEngineHosts(overrides))
		ensureSniffer(root, opts.BlockQUIC)
		ensureWhitelistFakeIP(root, hostList)

		hosts := anyOf(hostExprs)
		if opts.BlockQUIC {
			q := and(simple("NETWORK", "UDP"), simple("DST-PORT", "443"), hosts)
			if src != nil {
				q.Children = append(q.Children, src)
			}
			injected = append(injected, q.top("REJECT"))
		}
		route := and(simple("NETWORK", "TCP"), hosts)
		if src != nil {
			route.Children = append(route.Children, src)
		}
		route.Children = append(route.Children, &ruleExpr{Type: "NOT", Children: []*ruleExpr{simple("IN-NAME", ListenerName)}})
		injected = append(injected, route.top(ProxyName))

		proxies.Content = append(proxies.Content, mapping(
			"name", ProxyName, "type", "http", "server", "127.0.0.1", "port", opts.EnginePort,
		))
		listener := mapping("name", ListenerName, "type", "mixed", "listen", "127.0.0.1", "port", opts.OutPort, "udp", false)
		listener.Content = append(listener.Content, scalar("users"), &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle})
		listeners.Content = append(listeners.Content, listener)
	}
	res.Rules = len(injected)
	if len(listeners.Content) == 0 {
		deleteKey(root, "listeners")
	}

	rules := seqOf(root, "rules")
	seenRules := make(map[string]bool, len(injected)+len(rules.Content))
	nodes := make([]*yaml.Node, 0, len(injected)+len(rules.Content))
	for _, r := range injected {
		if seenRules[r] {
			continue
		}
		seenRules[r] = true
		n := scalar(r)
		n.LineComment = markerComment
		nodes = append(nodes, n)
	}
	for _, n := range rules.Content {
		if hasMarker(n) || strings.Contains(n.Value, "IN-NAME,"+ListenerName) || seenRules[n.Value] {
			continue
		}
		seenRules[n.Value] = true
		nodes = append(nodes, n)
	}
	rules.Content = nodes

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), res, nil
}

func convertOverrideRule(raw string, policies, providers map[string]bool, src *ruleExpr) (string, error) {
	expr, policy, err := parseTopRule(raw)
	if err != nil {
		return "", err
	}
	if expr.Type == "MATCH" {
		return "", fmt.Errorf("MATCH rules are not merged")
	}
	if !policies[policy] {
		return "", fmt.Errorf("policy %q does not exist in the config", policy)
	}
	topParams := filterMihomoParams(expr.Type, expr.Params)
	if isLogic(expr.Type) {
		expr.Params = nil
	}
	expr, err = convert(expr)
	if err != nil {
		return "", err
	}
	for _, rs := range expr.ruleSets() {
		if !providers[rs] {
			return "", fmt.Errorf("rule-provider %q does not exist", rs)
		}
	}
	if src == nil {
		if isLogic(expr.Type) {
			expr.Params = topParams
		}
		return expr.top(policy), nil
	}
	wrapped := and(expr, src)
	if isLogic(expr.Type) {
		wrapped.Params = topParams
	}
	return wrapped.top(policy), nil
}

func sourceExpr(cidrs []string) (*ruleExpr, error) {
	var subs []*ruleExpr
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			ip := net.ParseIP(c)
			if ip == nil {
				return nil, fmt.Errorf("invalid source address %q", c)
			}
			if ip.To4() != nil {
				c += "/32"
			} else {
				c += "/128"
			}
		}
		if _, _, err := net.ParseCIDR(c); err != nil {
			return nil, fmt.Errorf("invalid source address %q", c)
		}
		subs = append(subs, simple("SRC-IP-CIDR", c))
	}
	if len(subs) == 0 {
		return nil, nil
	}
	return anyOf(subs), nil
}

func anyOf(subs []*ruleExpr) *ruleExpr {
	if len(subs) == 1 {
		return subs[0]
	}
	return &ruleExpr{Type: "OR", Children: subs}
}

// hostMatchers converts Stash hostname patterns into coarse mihomo matchers.
// Over-matching is harmless: the engine applies the exact Stash semantics and
// tunnels anything it should not decrypt.
func hostMatchers(hosts []string) ([]*ruleExpr, []string) {
	var (
		out   []*ruleExpr
		warns []string
		seen  = map[string]bool{}
	)
	add := func(e *ruleExpr) {
		k := e.sub()
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.HasPrefix(h, "-") {
			continue
		}
		if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[:i], ":") {
			h = h[:i]
		}
		h = strings.Trim(h, "[]")
		switch {
		case net.ParseIP(h) != nil:
			bits := "/32"
			if net.ParseIP(h).To4() == nil {
				bits = "/128"
			}
			add(simple("IP-CIDR", h+bits, "no-resolve"))
		case strings.HasPrefix(h, "+."):
			add(simple("DOMAIN-SUFFIX", h[2:]))
		case strings.HasPrefix(h, "*.") && !strings.ContainsAny(h[2:], "*?"):
			add(simple("DOMAIN-SUFFIX", h[2:]))
		case !strings.ContainsAny(h, "*?"):
			add(simple("DOMAIN", h))
		default:
			if h == "*" {
				warns = append(warns, "mitm hostname * decrypts every HTTPS connection of the selected clients")
			}
			add(simple("DOMAIN-REGEX", globRegex(h)))
		}
	}
	return out, warns
}

func globRegex(glob string) string {
	var b strings.Builder
	b.WriteString("^")
	for _, r := range glob {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return b.String()
}

// convertProvider adapts a Stash rule-provider to mihomo.
func convertProvider(name string, node yaml.Node) (*yaml.Node, error) {
	var m map[string]any
	if err := node.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("empty provider")
	}
	u, _ := m["url"].(string)
	if _, ok := m["type"]; !ok {
		if u == "" {
			return nil, fmt.Errorf("provider has neither type nor url")
		}
		m["type"] = "http"
	}
	if _, ok := m["behavior"]; !ok {
		m["behavior"] = "classical"
	}
	if _, ok := m["format"]; !ok {
		format := "text"
		if u != "" {
			if pu, err := url.Parse(u); err == nil {
				p := strings.ToLower(pu.Path)
				switch {
				case strings.HasSuffix(p, ".yaml"), strings.HasSuffix(p, ".yml"):
					format = "yaml"
				case strings.HasSuffix(p, ".mrs"):
					format = "mrs"
				}
			}
		}
		m["format"] = format
	}
	if _, ok := m["interval"]; !ok && m["type"] == "http" {
		m["interval"] = 86400
	}
	if _, ok := m["path"]; !ok && m["type"] == "http" {
		m["path"] = "./rule_provider/" + providerFileName(name, fmt.Sprint(m["format"]))
	}
	var out yaml.Node
	if err := out.Encode(m); err != nil {
		return nil, err
	}
	return &out, nil
}

func providerFileName(name, format string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	safe := strings.Trim(b.String(), ".")
	if safe == "" {
		safe = "mitm_provider"
	}
	ext := ".list"
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "yaml":
		ext = ".yaml"
	case "mrs":
		ext = ".mrs"
	}
	lower := strings.ToLower(safe)
	if strings.HasSuffix(lower, ext) || (ext == ".yaml" && strings.HasSuffix(lower, ".yml")) {
		return safe
	}
	return safe + ext
}

// mitmDNSHost is a fake-ip inside Clash's default fake-ip-range so hijacked
// domains never resolve to a public website when DNS leaks.
const mitmDNSHost = "198.18.0.2"

// injectDNSHosts writes Clash hosts entries for virtual local-only hijack
// domains (such as boxjs.com) so they resolve locally even outside Fake-IP
// mode. Real upstream force-http-engine hosts (e.g. amdc.m.taobao.com:80) and
// IP literals are skipped so non-rejected traffic can still dial the real origin.
func injectDNSHosts(root *yaml.Node, hostList []string) {
	if len(hostList) == 0 {
		return
	}
	hosts := mapOf(root, "hosts")
	seen := map[string]bool{}
	for _, raw := range hostList {
		key := clashHostKey(raw)
		if key == "" || seen[key] || !isVirtualHijackHost(key) {
			continue
		}
		seen[key] = true
		if n := get(hosts, key); n != nil {
			n.Kind, n.Tag, n.Value, n.LineComment = yaml.ScalarNode, "!!str", mitmDNSHost, markerComment
			continue
		}
		val := scalar(mitmDNSHost)
		val.LineComment = markerComment
		hosts.Content = append(hosts.Content, scalar(key), val)
	}
	if len(hosts.Content) == 0 {
		deleteKey(root, "hosts")
	}
}

func isVirtualHijackHost(clashKey string) bool {
	k := strings.ToLower(strings.TrimPrefix(clashKey, "+."))
	if net.ParseIP(strings.Trim(k, "[]")) != nil {
		return false
	}
	switch k {
	case "boxjs.com", "boxjs.net", "script.hub", "sub.store":
		return true
	}
	return strings.HasSuffix(k, ".boxjs.com") || strings.HasSuffix(k, ".boxjs.net")
}

// cleanSniffer reverts sniffer entries injected or flipped by Patch.
func cleanSniffer(root *yaml.Node) {
	if root == nil || root.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if k.Value != "sniffer" {
			continue
		}
		if hasMappingEntryMarker(k, v) {
			root.Content = append(root.Content[:i], root.Content[i+2:]...)
			return
		}
		if v.Kind != yaml.MappingNode {
			return
		}
		kept := v.Content[:0]
		for j := 0; j+1 < len(v.Content); j += 2 {
			ck, cv := v.Content[j], v.Content[j+1]
			if ck.Value == "sniff" {
				if hasMarker(ck) {
					continue
				}
				if cv.Kind == yaml.MappingNode {
					pKept := cv.Content[:0]
					for p := 0; p+1 < len(cv.Content); p += 2 {
						if hasMappingEntryMarker(cv.Content[p], cv.Content[p+1]) {
							continue
						}
						pKept = append(pKept, cv.Content[p], cv.Content[p+1])
					}
					cv.Content = pKept
				}
				kept = append(kept, ck, cv)
				continue
			}
			if hasMarker(ck) {
				continue
			}
			if hasMarker(cv) && (ck.Value == "enable" || ck.Value == "parse-pure-ip" || ck.Value == "force-dns-mapping") {
				cv.Kind = yaml.ScalarNode
				cv.Tag = "!!bool"
				cv.Value = "false"
				cv.LineComment = ""
			}
			kept = append(kept, ck, cv)
		}
		v.Content = kept
		return
	}
}

// ensureSniffer makes sure mihomo sniffs TLS/HTTP (and QUIC when blocking
// QUIC) on pure-IP connections so apps using HTTPDNS still match MITM domain
// and QUIC-rejection rules.
func ensureSniffer(root *yaml.Node, blockQUIC bool) {
	sniffer := get(root, "sniffer")
	if sniffer == nil || sniffer.Kind != yaml.MappingNode {
		if sniffer != nil {
			deleteKey(root, "sniffer")
		}
		k := scalar("sniffer")
		k.LineComment = markerComment
		sniffer = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		root.Content = append(root.Content, k, sniffer)
	}
	setSnifferBool(sniffer, "enable")
	setSnifferBool(sniffer, "parse-pure-ip")
	setSnifferBool(sniffer, "force-dns-mapping")

	sniff := get(sniffer, "sniff")
	if sniff == nil || sniff.Kind != yaml.MappingNode {
		if sniff != nil {
			deleteKey(sniffer, "sniff")
		}
		sk := scalar("sniff")
		sk.LineComment = markerComment
		sniff = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		sniffer.Content = append(sniffer.Content, sk, sniff)
	}
	if get(sniff, "TLS") == nil {
		k := scalar("TLS")
		k.LineComment = markerComment
		sniff.Content = append(sniff.Content, k, mapping("ports", []int{443, 8443}))
	}
	if get(sniff, "HTTP") == nil {
		k := scalar("HTTP")
		k.LineComment = markerComment
		sniff.Content = append(sniff.Content, k, mapping("ports", []any{80, "8080-8880"}, "override-destination", true))
	}
	if blockQUIC && get(sniff, "QUIC") == nil {
		k := scalar("QUIC")
		k.LineComment = markerComment
		sniff.Content = append(sniff.Content, k, mapping("ports", []int{443}))
	}
}

func setSnifferBool(sniffer *yaml.Node, key string) {
	if v := get(sniffer, key); v != nil {
		if !strings.EqualFold(strings.TrimSpace(v.Value), "true") {
			v.Kind = yaml.ScalarNode
			v.Tag = "!!bool"
			v.Value = "true"
			v.LineComment = markerComment
		}
		return
	}
	k := scalar(key)
	k.LineComment = markerComment
	v := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}
	sniffer.Content = append(sniffer.Content, k, v)
}

// cleanWhitelistFakeIP removes fake-ip-filter entries injected by Patch.
func cleanWhitelistFakeIP(root *yaml.Node) {
	dns := get(root, "dns")
	if dns == nil || dns.Kind != yaml.MappingNode {
		return
	}
	filter := get(dns, "fake-ip-filter")
	if filter == nil || filter.Kind != yaml.SequenceNode {
		return
	}
	kept := filter.Content[:0]
	for _, item := range filter.Content {
		if hasMarker(item) {
			continue
		}
		kept = append(kept, item)
	}
	filter.Content = kept
}

// ensureWhitelistFakeIP adds MITM hostnames to dns.fake-ip-filter when Mihomo
// runs in fake-ip whitelist mode, so decrypted domains always receive Fake-IPs
// instead of falling back to real CDN IPs.
func ensureWhitelistFakeIP(root *yaml.Node, hostList []string) {
	if len(hostList) == 0 {
		return
	}
	dns := get(root, "dns")
	if dns == nil || dns.Kind != yaml.MappingNode {
		return
	}
	em := get(dns, "enhanced-mode")
	fm := get(dns, "fake-ip-filter-mode")
	if em == nil || !strings.EqualFold(strings.TrimSpace(em.Value), "fake-ip") {
		return
	}
	if fm == nil || !strings.EqualFold(strings.TrimSpace(fm.Value), "whitelist") {
		return
	}
	filter := seqOf(dns, "fake-ip-filter")
	seen := make(map[string]bool, len(filter.Content))
	for _, item := range filter.Content {
		seen[strings.ToLower(strings.TrimSpace(item.Value))] = true
	}
	for _, raw := range hostList {
		key := clashHostKey(raw)
		if key == "" {
			continue
		}
		if net.ParseIP(strings.Trim(key, "[]")) != nil {
			continue
		}
		lk := strings.ToLower(key)
		if seen[lk] {
			continue
		}
		seen[lk] = true
		n := scalar(key)
		n.LineComment = markerComment
		filter.Content = append(filter.Content, n)
	}
}

func hasMarker(n *yaml.Node) bool {
	return n != nil && strings.Contains(n.LineComment, markerComment)
}

func hasMappingEntryMarker(k, v *yaml.Node) bool {
	if hasMarker(k) || hasMarker(v) {
		return true
	}
	if v != nil && strings.Contains(v.HeadComment, markerComment) {
		return true
	}
	if v != nil && v.Kind == yaml.MappingNode && len(v.Content) > 0 && strings.Contains(v.Content[0].HeadComment, markerComment) {
		return true
	}
	return false
}

func clashHostKey(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" || h == "*" || strings.HasPrefix(h, "-") {
		return ""
	}
	if i := strings.LastIndex(h, ":"); i > 0 {
		// strip :port when the suffix looks numeric
		if port := h[i+1:]; port != "" && strings.Trim(port, "0123456789") == "" {
			h = h[:i]
		}
	}
	h = strings.TrimPrefix(h, "*.")
	if h == "" {
		return ""
	}
	if strings.HasPrefix(raw, "*.") || strings.Contains(raw, "*.") {
		return "+." + h
	}
	return h
}

func get(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func deleteKey(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}

func ensure(m *yaml.Node, key string, kind yaml.Kind, tag string) *yaml.Node {
	if n := get(m, key); n != nil {
		if n.Kind == kind {
			return n
		}
		*n = yaml.Node{Kind: kind, Tag: tag}
		return n
	}
	n := &yaml.Node{Kind: kind, Tag: tag}
	m.Content = append(m.Content, scalar(key), n)
	return n
}

func seqOf(m *yaml.Node, key string) *yaml.Node { return ensure(m, key, yaml.SequenceNode, "!!seq") }
func mapOf(m *yaml.Node, key string) *yaml.Node { return ensure(m, key, yaml.MappingNode, "!!map") }

func removeNamed(seq *yaml.Node, name string) {
	kept := seq.Content[:0]
	for _, item := range seq.Content {
		if n := get(item, "name"); n != nil && n.Value == name {
			continue
		}
		kept = append(kept, item)
	}
	seq.Content = kept
}

func scalar(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }

func mapping(kv ...any) *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(kv); i += 2 {
		var v yaml.Node
		_ = v.Encode(kv[i+1])
		m.Content = append(m.Content, scalar(kv[i].(string)), &v)
	}
	return m
}
