// Package rewrite implements Stash style http rewrite rules: url-rewrite,
// header-rewrite and body-rewrite.
package rewrite

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dlclark/regexp2"
	"github.com/itchyny/gojq"
)

const regexTimeout = 2 * time.Second

// Phase selects whether a rule applies to the request or the response.
type Phase int

const (
	PhaseRequest Phase = iota
	PhaseResponse
)

func (p Phase) String() string {
	if p == PhaseRequest {
		return "request"
	}
	return "response"
}

// URLAction is the action of a url-rewrite rule.
type URLAction string

const (
	ActionReject      URLAction = "reject"
	ActionReject200   URLAction = "reject-200"
	ActionRejectImg   URLAction = "reject-img"
	ActionRejectDict  URLAction = "reject-dict"
	ActionRejectArray URLAction = "reject-array"
	Action302         URLAction = "302"
	Action307         URLAction = "307"
	ActionTransparent URLAction = "transparent"
)

var urlActions = map[string]URLAction{
	"reject": ActionReject, "reject-200": ActionReject200, "reject-img": ActionRejectImg,
	"reject-dict": ActionRejectDict, "reject-array": ActionRejectArray,
	"302": Action302, "307": Action307, "transparent": ActionTransparent,
}

// IsReject reports whether the action answers the request locally.
func (a URLAction) IsReject() bool { return strings.HasPrefix(string(a), "reject") }

// URLRule is a compiled url-rewrite entry.
type URLRule struct {
	Raw         string
	Source      string
	pattern     urlMatcher
	Replacement string
	Action      URLAction
}

// HeaderOp is the operation of a header-rewrite rule.
type HeaderOp string

const (
	HeaderAdd          HeaderOp = "add"
	HeaderDel          HeaderOp = "del"
	HeaderReplace      HeaderOp = "replace"
	HeaderReplaceRegex HeaderOp = "replace-regex"
)

// HeaderRule is a compiled header-rewrite entry.
type HeaderRule struct {
	Raw     string
	Source  string
	pattern urlMatcher
	Phase   Phase
	Op      HeaderOp
	Name    string
	Value   string
	valueRe *regexp2.Regexp
}

// BodyOp is the operation of a body-rewrite rule.
type BodyOp string

const (
	BodyReplaceRegex BodyOp = "replace-regex"
	BodyJQ           BodyOp = "jq"
)

type replacePair struct {
	re   *regexp2.Regexp
	with string
}

// BodyRule is a compiled body-rewrite entry.
type BodyRule struct {
	Raw     string
	Source  string
	pattern urlMatcher
	Phase   Phase
	Op      BodyOp
	pairs   []replacePair
	jq      *gojq.Code
}

type urlMatcher struct {
	re2 *regexp.Regexp
	re  *regexp2.Regexp
}

func hasNonRE2Escape(expr string) bool {
	for i := 0; i+1 < len(expr); i++ {
		if expr[i] != '\\' {
			continue
		}
		switch expr[i+1] {
		case 'u', 'p', 'P', 'c', 'k':
			return true
		case '\\':
			i++
		}
	}
	return false
}

func compileMatcher(expr string) (urlMatcher, error) {
	re, err := compileRegex(expr)
	if err != nil {
		return urlMatcher{}, err
	}
	m := urlMatcher{re: re}
	if !hasNonRE2Escape(expr) {
		if re2, err := regexp.Compile(expr); err == nil {
			m.re2 = re2
		}
	}
	return m, nil
}

func (m urlMatcher) match(s string) bool {
	if m.re2 != nil {
		return m.re2.MatchString(s)
	}
	return matches(m.re, s)
}

func compileRegex(expr string) (*regexp2.Regexp, error) {
	re, err := regexp2.Compile(expr, regexp2.None)
	if err != nil {
		return nil, err
	}
	re.MatchTimeout = regexTimeout
	return re, nil
}

func matches(re *regexp2.Regexp, s string) bool {
	ok, err := re.MatchString(s)
	return err == nil && ok
}

// ParseURLRewrite parses "<regex> <replacement|-> <action>".
func ParseURLRewrite(line, source string) (*URLRule, error) {
	tok, err := tokenize(line)
	if err != nil {
		return nil, err
	}
	var pattern, replacement, action string
	switch len(tok) {
	case 2:
		pattern, action = tok[0], tok[1]
	case 3:
		pattern, replacement, action = tok[0], tok[1], tok[2]
	default:
		return nil, fmt.Errorf("url-rewrite expects 3 fields, got %d", len(tok))
	}
	act, ok := urlActions[strings.ToLower(action)]
	if !ok {
		return nil, fmt.Errorf("unsupported url-rewrite action %q", action)
	}
	if !act.IsReject() && (replacement == "" || replacement == "-") {
		return nil, fmt.Errorf("url-rewrite action %s needs a replacement URL", act)
	}
	re, err := compileMatcher(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid regex %q: %w", pattern, err)
	}
	return &URLRule{Raw: line, Source: source, pattern: re, Replacement: replacement, Action: act}, nil
}

// ParseHeaderRewrite parses "<regex> <request|response>-<op> <name> [args...]".
func ParseHeaderRewrite(line, source string) (*HeaderRule, error) {
	tok, err := tokenize(line)
	if err != nil {
		return nil, err
	}
	if len(tok) < 3 {
		return nil, fmt.Errorf("header-rewrite expects at least 3 fields, got %d", len(tok))
	}
	phase, op, err := splitPhaseOp(tok[1])
	if err != nil {
		return nil, err
	}
	rule := &HeaderRule{Raw: line, Source: source, Phase: phase, Op: HeaderOp(op), Name: http.CanonicalHeaderKey(tok[2])}
	switch rule.Op {
	case HeaderDel:
	case HeaderAdd, HeaderReplace:
		if len(tok) < 4 {
			return nil, fmt.Errorf("header %s needs a value", op)
		}
		rule.Value = strings.Join(tok[3:], " ")
	case HeaderReplaceRegex:
		if len(tok) < 4 {
			return nil, fmt.Errorf("header replace-regex needs a regex and a replacement")
		}
		if rule.valueRe, err = compileRegex(tok[3]); err != nil {
			return nil, fmt.Errorf("invalid regex %q: %w", tok[3], err)
		}
		rule.Value = strings.Join(tok[4:], " ")
	default:
		return nil, fmt.Errorf("unsupported header-rewrite type %q", tok[1])
	}
	if rule.pattern, err = compileMatcher(tok[0]); err != nil {
		return nil, fmt.Errorf("invalid regex %q: %w", tok[0], err)
	}
	return rule, nil
}

// ParseBodyRewrite parses "<regex> <request|response>-replace-regex <re> <with> [<re> <with>...]"
// and "<regex> <request|response>-jq <expression>".
func ParseBodyRewrite(line, source string) (*BodyRule, error) {
	pat, phaseOp, rest, err := splitFirstTwoTokens(line)
	if err != nil {
		return nil, fmt.Errorf("body-rewrite expects at least 3 fields: %w", err)
	}
	if rest == "" {
		return nil, fmt.Errorf("body-rewrite expects at least 3 fields, got 2")
	}
	phase, op, err := splitPhaseOp(phaseOp)
	if err != nil {
		return nil, err
	}
	rule := &BodyRule{Raw: line, Source: source, Phase: phase, Op: BodyOp(op)}
	switch rule.Op {
	case BodyReplaceRegex:
		args, err := tokenize(rest)
		if err != nil {
			return nil, err
		}
		if len(args) == 0 || len(args)%2 != 0 {
			return nil, fmt.Errorf("body replace-regex needs regex/replacement pairs")
		}
		for i := 0; i < len(args); i += 2 {
			re, err := compileRegex(args[i])
			if err != nil {
				return nil, fmt.Errorf("invalid regex %q: %w", args[i], err)
			}
			rule.pairs = append(rule.pairs, replacePair{re: re, with: args[i+1]})
		}
	case BodyJQ:
		q, err := parseJQExpr(rest)
		if err != nil {
			return nil, fmt.Errorf("invalid jq expression: %w", err)
		}
		if rule.jq, err = gojq.Compile(q); err != nil {
			return nil, fmt.Errorf("invalid jq expression: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported body-rewrite type %q", phaseOp)
	}
	if rule.pattern, err = compileMatcher(pat); err != nil {
		return nil, fmt.Errorf("invalid regex %q: %w", pat, err)
	}
	return rule, nil
}

// parseJQExpr parses a Stash request-jq / response-jq expression. Stash allows
// either shell-quoted ('...' / "...") or raw unquoted jq expressions
// containing double quotes (e.g. type == "object").
func parseJQExpr(raw string) (*gojq.Query, error) {
	expr := strings.TrimSpace(raw)
	if len(expr) >= 2 && expr[0] == '\'' && expr[len(expr)-1] == '\'' && !strings.ContainsRune(expr[1:len(expr)-1], '\'') {
		expr = expr[1 : len(expr)-1]
	}
	// If wrapped in a single outer double-quoted shell token whose unquoted
	// contents compile as a valid jq program (excluding bare string literals
	// like "hello" whose unquoted form fails gojq.Compile), prefer the unquoted
	// program.
	if len(expr) >= 2 && expr[0] == '"' && expr[len(expr)-1] == '"' {
		if toks, terr := tokenize(expr); terr == nil && len(toks) == 1 {
			if q2, err2 := gojq.Parse(toks[0]); err2 == nil {
				if _, cerr := gojq.Compile(q2); cerr == nil {
					return q2, nil
				}
			}
		}
	}
	return gojq.Parse(expr)
}

func splitPhaseOp(s string) (Phase, string, error) {
	s = strings.ToLower(s)
	switch {
	case strings.HasPrefix(s, "request-"):
		return PhaseRequest, strings.TrimPrefix(s, "request-"), nil
	case strings.HasPrefix(s, "response-"):
		return PhaseResponse, strings.TrimPrefix(s, "response-"), nil
	case strings.HasPrefix(s, "header-"):
		return PhaseRequest, strings.TrimPrefix(s, "header-"), nil
	}
	return 0, "", fmt.Errorf("unsupported rewrite type %q", s)
}

// Rewrite applies the url-rewrite rule to url.
func (r *URLRule) Rewrite(url string) string {
	out, err := r.pattern.re.Replace(url, r.Replacement, -1, 1)
	if err != nil {
		return url
	}
	return out
}

// ScriptRule is a compiled http.script entry with its JavaScript source loaded.
type ScriptRule struct {
	Source      string // override display name
	Name        string
	Phase       Phase
	pattern     urlMatcher
	RequireBody bool
	BinaryMode  bool
	Timeout     time.Duration
	MaxSize     int64
	Argument    any
	Code        string
}

// Match reports whether the script applies to url.
func (r *ScriptRule) Match(url string) bool { return r.pattern.match(url) }

// MockRule is a compiled http.mock entry that answers matching requests locally.
type MockRule struct {
	Source     string
	MatchRaw   string
	pattern    urlMatcher
	StatusCode int
	Headers    http.Header
	Body       []byte
}

// NewMockRule compiles an http.mock entry.
func NewMockRule(source, match string, statusCode int, headers map[string]string, body []byte) (*MockRule, error) {
	re, err := compileMatcher(match)
	if err != nil {
		return nil, fmt.Errorf("invalid mock match %q: %w", match, err)
	}
	if statusCode <= 0 {
		statusCode = http.StatusOK
	}
	h := make(http.Header, len(headers))
	for k, v := range headers {
		h.Set(k, v)
	}
	return &MockRule{
		Source:     source,
		MatchRaw:   match,
		pattern:    re,
		StatusCode: statusCode,
		Headers:    h,
		Body:       append([]byte(nil), body...),
	}, nil
}

// HTTPRule is an HTTP-layer REJECT/REJECT-DROP rule compiled from Stash rules
// using URL-REGEX and/or USER-AGENT (which mihomo cannot match at L4).
type HTTPRule struct {
	Raw        string
	Source     string
	URLRegex   []urlMatcher
	UserAgents []*regexp.Regexp
}

// Match reports whether the rule matches the given HTTP request URL and User-Agent.
func (r *HTTPRule) Match(rawURL, userAgent string) bool {
	for _, m := range r.URLRegex {
		if !m.match(rawURL) {
			return false
		}
	}
	if len(r.UserAgents) > 0 {
		decodedUA := userAgent
		if u, err := url.PathUnescape(userAgent); err == nil {
			decodedUA = u
		}
		for _, re := range r.UserAgents {
			if !re.MatchString(userAgent) && (decodedUA == userAgent || !re.MatchString(decodedUA)) {
				return false
			}
		}
	}
	return len(r.URLRegex) > 0 || len(r.UserAgents) > 0
}

// ParseHTTPRule parses a Stash rule into an HTTP-layer reject rule when it uses
// URL-REGEX and/or USER-AGENT targeting REJECT/REJECT-DROP. Returns ok=false
// when the rule is not an HTTP-layer rule (e.g. DOMAIN / IP-CIDR).
func ParseHTTPRule(raw, source string) (rule *HTTPRule, ok bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false, nil
	}
	typ, rest, found := strings.Cut(s, ",")
	if !found {
		return nil, false, nil
	}
	typ = strings.ToUpper(strings.TrimSpace(typ))
	type cond struct {
		typ     string
		payload string
	}
	var conds []cond
	var policy string
	switch typ {
	case "URL-REGEX", "USER-AGENT":
		parts := strings.Split(rest, ",")
		if len(parts) < 2 {
			return nil, false, nil
		}
		// Policy is the first recognized action token after payload (regex itself may contain commas).
		idx := -1
		for i := len(parts) - 1; i >= 1; i-- {
			p := strings.ToUpper(strings.TrimSpace(parts[i]))
			if p == "REJECT" || p == "REJECT-DROP" {
				idx = i
				policy = p
				break
			}
		}
		if idx < 1 {
			return nil, false, nil
		}
		conds = append(conds, cond{typ: typ, payload: strings.TrimSpace(strings.Join(parts[:idx], ","))})
	case "AND":
		rest = strings.TrimSpace(rest)
		if !strings.HasPrefix(rest, "(") {
			return nil, false, nil
		}
		depth, endIdx := 0, -1
		for i, ch := range rest {
			if ch == '(' {
				depth++
			} else if ch == ')' {
				depth--
				if depth == 0 {
					endIdx = i
					break
				}
			}
		}
		if endIdx < 0 {
			return nil, false, nil
		}
		group := rest[1:endIdx]
		tail := strings.TrimPrefix(strings.TrimSpace(rest[endIdx+1:]), ",")
		tailFields := strings.Split(tail, ",")
		if len(tailFields) == 0 {
			return nil, false, nil
		}
		policy = strings.ToUpper(strings.TrimSpace(tailFields[0]))
		if policy != "REJECT" && policy != "REJECT-DROP" {
			return nil, false, nil
		}
		// Extract top-level "(TYPE,PAYLOAD)" children.
		depth = 0
		start := -1
		for i, ch := range group {
			if ch == '(' {
				if depth == 0 {
					start = i + 1
				}
				depth++
			} else if ch == ')' {
				depth--
				if depth == 0 && start >= 0 {
					sub := strings.TrimSpace(group[start:i])
					ct, cp, hasComma := strings.Cut(sub, ",")
					if !hasComma {
						return nil, false, nil
					}
					ct = strings.ToUpper(strings.TrimSpace(ct))
					if ct != "URL-REGEX" && ct != "USER-AGENT" {
						return nil, false, nil
					}
					conds = append(conds, cond{typ: ct, payload: strings.TrimSpace(cp)})
					start = -1
				}
			}
		}
		if len(conds) == 0 {
			return nil, false, nil
		}
	default:
		return nil, false, nil
	}

	hr := &HTTPRule{Raw: raw, Source: source}
	for _, c := range conds {
		switch c.typ {
		case "URL-REGEX":
			m, cerr := compileMatcher(c.payload)
			if cerr != nil {
				return nil, true, fmt.Errorf("invalid URL-REGEX %q: %w", c.payload, cerr)
			}
			hr.URLRegex = append(hr.URLRegex, m)
		case "USER-AGENT":
			re, cerr := compileUserAgentMatcher(c.payload)
			if cerr != nil {
				return nil, true, fmt.Errorf("invalid USER-AGENT %q: %w", c.payload, cerr)
			}
			hr.UserAgents = append(hr.UserAgents, re)
		}
	}
	return hr, true, nil
}

// compileUserAgentMatcher compiles a Stash USER-AGENT glob pattern (e.g.
// "Cainiao4iPhone*", "%E6%B7%98%E5%AE%9D.*"). Both glob "*" and regex-style
// ".*" are treated as wildcard runs so overrides written in either convention
// match accurately.
func compileUserAgentMatcher(pattern string) (*regexp.Regexp, error) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return nil, fmt.Errorf("empty USER-AGENT pattern")
	}
	var b strings.Builder
	b.WriteString("(?i)^")
	for i := 0; i < len(p); i++ {
		if p[i] == '.' && i+1 < len(p) && p[i+1] == '*' {
			b.WriteString(".*")
			i++
			continue
		}
		switch p[i] {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(string(p[i])))
		}
	}
	b.WriteByte('$')
	return regexp.Compile(b.String())
}

// Engine is a compiled, immutable set of rewrite rules.
type Engine struct {
	Hosts     *HostMatcher
	HTTPRules []*HTTPRule
	URL       []*URLRule
	Header    []*HeaderRule
	Body      []*BodyRule
	Mocks     []*MockRule
	Scripts   []*ScriptRule
}

// MatchHTTPRule returns the first HTTP-layer REJECT rule matching url and userAgent.
func (e *Engine) MatchHTTPRule(rawURL, userAgent string) *HTTPRule {
	for _, r := range e.HTTPRules {
		if r.Match(rawURL, userAgent) {
			return r
		}
	}
	return nil
}

// MatchMock returns the first http.mock rule matching url.
func (e *Engine) MatchMock(url string) *MockRule {
	for _, r := range e.Mocks {
		if r.pattern.match(url) {
			return r
		}
	}
	return nil
}

// MatchScripts returns every script of the phase that matches url, in order.
func (e *Engine) MatchScripts(phase Phase, url string) []*ScriptRule {
	var out []*ScriptRule
	for _, r := range e.Scripts {
		if r.Phase == phase && r.Match(url) {
			out = append(out, r)
		}
	}
	return out
}

// HasScripts reports whether any script of the phase matches url.
func (e *Engine) HasScripts(phase Phase, url string) bool {
	return len(e.MatchScripts(phase, url)) > 0
}

// NewScriptRule compiles a script match pattern.
func NewScriptRule(match, name, typ, source string, requireBody, binaryMode bool, timeoutSec, maxSize int, argument any, code string) (*ScriptRule, error) {
	phase := PhaseRequest
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "", "request":
		phase = PhaseRequest
	case "response":
		phase = PhaseResponse
	default:
		return nil, fmt.Errorf("unsupported script type %q", typ)
	}
	re, err := compileMatcher(match)
	if err != nil {
		return nil, fmt.Errorf("invalid script match %q: %w", match, err)
	}
	to := time.Duration(timeoutSec) * time.Second
	if to <= 0 {
		to = 10 * time.Second
	}
	ms := int64(maxSize)
	if ms < 0 {
		ms = 0
	}
	return &ScriptRule{
		Source: source, Name: name, Phase: phase, pattern: re,
		RequireBody: requireBody, BinaryMode: binaryMode,
		Timeout: to, MaxSize: ms, Argument: argument, Code: code,
	}, nil
}

// MatchURL returns the first url-rewrite rule matching url.
func (e *Engine) MatchURL(url string) *URLRule {
	for _, r := range e.URL {
		if r.pattern.match(url) {
			return r
		}
	}
	return nil
}

// ApplyHeaders runs every header rule of the phase that matches url and
// returns the raw rules that were applied.
func (e *Engine) ApplyHeaders(phase Phase, url string, h http.Header) []string {
	var applied []string
	for _, r := range e.Header {
		if r.Phase != phase || !r.pattern.match(url) {
			continue
		}
		switch r.Op {
		case HeaderAdd:
			h.Add(r.Name, r.Value)
		case HeaderDel:
			h.Del(r.Name)
		case HeaderReplace:
			if _, ok := h[r.Name]; !ok {
				continue
			}
			h.Set(r.Name, r.Value)
		case HeaderReplaceRegex:
			vals, ok := h[r.Name]
			if !ok {
				continue
			}
			for i, v := range vals {
				if nv, err := r.valueRe.Replace(v, r.Value, -1, -1); err == nil {
					vals[i] = nv
				}
			}
		}
		applied = append(applied, r.Raw)
	}
	return applied
}

// HasBodyRules reports whether any body rule of the phase matches url.
func (e *Engine) HasBodyRules(phase Phase, url string) bool {
	for _, r := range e.Body {
		if r.Phase == phase && r.pattern.match(url) {
			return true
		}
	}
	return false
}

// ApplyBody runs every body rule of the phase matching url. Rules that fail
// (for example jq on a non JSON body) are reported in errs and skipped.
func (e *Engine) ApplyBody(phase Phase, url string, body []byte) (out []byte, applied []string, errs []error) {
	out = body
	for _, r := range e.Body {
		if r.Phase != phase || !r.pattern.match(url) {
			continue
		}
		next, err := r.apply(out)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.Raw, err))
			continue
		}
		out = next
		applied = append(applied, r.Raw)
	}
	return out, applied, errs
}

func (r *BodyRule) apply(body []byte) ([]byte, error) {
	switch r.Op {
	case BodyReplaceRegex:
		s := string(body)
		for _, p := range r.pairs {
			ns, err := p.re.Replace(s, p.with, -1, -1)
			if err != nil {
				return nil, err
			}
			s = ns
		}
		return []byte(s), nil
	case BodyJQ:
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var input any
		if err := dec.Decode(&input); err != nil {
			return nil, fmt.Errorf("body is not JSON: %w", err)
		}
		iter := r.jq.Run(input)
		v, ok := iter.Next()
		if !ok {
			return nil, fmt.Errorf("jq produced no output")
		}
		if err, isErr := v.(error); isErr {
			return nil, err
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(v); err != nil {
			return nil, err
		}
		return bytes.TrimRight(buf.Bytes(), "\n"), nil
	}
	return body, nil
}
