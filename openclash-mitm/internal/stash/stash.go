// Package stash loads Stash override (.stoverride) files.
package stash

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/vernesong/OpenClash/openclash-mitm/internal/rewrite"
	"github.com/vernesong/OpenClash/openclash-mitm/internal/script"
)

// ArgumentSpec is an entry in the top-level arguments section of a Stash override.
type ArgumentSpec struct {
	Type        string `yaml:"type"`
	Title       string `yaml:"title"`
	Description string `yaml:"description"`
	Default     any    `yaml:"default"`
}

// Mock is an http.mock entry that returns a synthetic response locally.
type Mock struct {
	Match      string            `yaml:"match"`
	StatusCode int               `yaml:"status-code"`
	Status     int               `yaml:"status"`
	Headers    map[string]string `yaml:"headers"`
	Text       *string           `yaml:"text"`
	Body       string            `yaml:"body"`
	Base64     string            `yaml:"base64"`
}

// Script is a http.script entry.
type Script struct {
	Match       string `yaml:"match"`
	Name        string `yaml:"name"`
	Type        string `yaml:"type"`
	RequireBody bool   `yaml:"require-body"`
	BinaryMode  bool   `yaml:"binary-mode"`
	Timeout     int    `yaml:"timeout"`
	MaxSize     int    `yaml:"max-size"`
	Argument    any    `yaml:"argument"`
}

// ScriptProvider is a script-providers entry.
type ScriptProvider = script.Provider

// HTTP is the http section of an override.
type HTTP struct {
	MITM            []string `yaml:"mitm"`
	ForceHTTPEngine []string `yaml:"force-http-engine"`
	URLRewrite      []string `yaml:"url-rewrite"`
	HeaderRewrite   []string `yaml:"header-rewrite"`
	BodyRewrite     []string `yaml:"body-rewrite"`
	Mock            []Mock   `yaml:"mock"`
	Script          []Script `yaml:"script"`
}

// Override is a parsed .stoverride file.
type Override struct {
	Path             string                    `yaml:"-"`
	Name             string                    `yaml:"name"`
	Desc             string                    `yaml:"desc"`
	HTTP             HTTP                      `yaml:"http"`
	Rules            []string                  `yaml:"rules"`
	RuleProviders    map[string]yaml.Node      `yaml:"rule-providers"`
	ScriptProviders  map[string]ScriptProvider `yaml:"script-providers"`
	ArgumentsVersion int                       `yaml:"arguments-version"`
	Arguments        map[string]ArgumentSpec   `yaml:"arguments"`
}

// DisplayName returns the override name, falling back to the file name.
func (o *Override) DisplayName() string {
	if n := strings.TrimSpace(o.Name); n != "" {
		return n
	}
	return filepath.Base(o.Path)
}

// ExpandString replaces ${args.<key>} placeholders in s using the override's
// declared argument defaults. Unknown keys are left intact.
func (o *Override) ExpandString(s string) string {
	if o == nil || len(o.Arguments) == 0 || !strings.Contains(s, "${args.") {
		return s
	}
	return expandArgString(s, o.Arguments)
}

// Load parses a single override file.
func Load(path string) (*Override, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(path, data)
}

// Parse parses override content. path is only used for messages.
func Parse(path string, data []byte) (*Override, error) {
	o := &Override{}
	if err := yaml.Unmarshal(data, o); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	o.Path = path
	return o, nil
}

// LoadAll parses every path. Files that fail to load are reported and skipped.
func LoadAll(paths []string) ([]*Override, []error) {
	var (
		out  []*Override
		errs []error
	)
	for _, p := range paths {
		o, err := Load(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, o)
	}
	return out, errs
}

// MITMHosts returns the merged, de-duplicated http.mitm list plus extra.
func MITMHosts(overrides []*Override, extra []string) []string {
	var all []string
	for _, o := range overrides {
		all = append(all, o.HTTP.MITM...)
	}
	all = append(all, extra...)
	return dedupe(all)
}

// ForceHTTPEngineHosts returns the merged http.force-http-engine list.
func ForceHTTPEngineHosts(overrides []*Override) []string {
	var all []string
	for _, o := range overrides {
		all = append(all, o.HTTP.ForceHTTPEngine...)
	}
	return dedupe(all)
}

// Warning is a non fatal problem found while compiling overrides.
type Warning struct {
	Source string
	Msg    string
}

func (w Warning) String() string { return w.Source + ": " + w.Msg }

// CompileOptions controls optional script loading while compiling.
type CompileOptions struct {
	Loader *script.Loader
}

// Compile builds the rewrite engine from the overrides. extraHosts are
// appended to the http.mitm list. opts may be nil; without a Loader, script
// rules that need a remote provider are skipped with a warning.
func Compile(overrides []*Override, extraHosts []string, opts *CompileOptions) (*rewrite.Engine, []Warning) {
	var warns []Warning
	hosts, errs := rewrite.NewHostMatcher(MITMHosts(overrides, extraHosts))
	for _, err := range errs {
		warns = append(warns, Warning{Source: "mitm", Msg: err.Error()})
	}
	e := &rewrite.Engine{Hosts: hosts}
	var loader *script.Loader
	if opts != nil {
		loader = opts.Loader
	}
	for _, o := range overrides {
		src := o.DisplayName()
		for _, raw := range o.Rules {
			expanded := o.ExpandString(raw)
			if hr, ok, err := rewrite.ParseHTTPRule(expanded, src); ok {
				if err != nil {
					warns = append(warns, Warning{Source: src, Msg: "http-rule skipped: " + err.Error()})
					continue
				}
				e.HTTPRules = append(e.HTTPRules, hr)
			}
		}
		for _, line := range o.HTTP.URLRewrite {
			r, err := rewrite.ParseURLRewrite(o.ExpandString(line), src)
			if err != nil {
				warns = append(warns, Warning{Source: src, Msg: "url-rewrite skipped: " + err.Error()})
				continue
			}
			e.URL = append(e.URL, r)
		}
		for _, line := range o.HTTP.HeaderRewrite {
			r, err := rewrite.ParseHeaderRewrite(o.ExpandString(line), src)
			if err != nil {
				warns = append(warns, Warning{Source: src, Msg: "header-rewrite skipped: " + err.Error()})
				continue
			}
			e.Header = append(e.Header, r)
		}
		for _, line := range o.HTTP.BodyRewrite {
			r, err := rewrite.ParseBodyRewrite(o.ExpandString(line), src)
			if err != nil {
				warns = append(warns, Warning{Source: src, Msg: "body-rewrite skipped: " + err.Error()})
				continue
			}
			e.Body = append(e.Body, r)
		}
		for _, m := range o.HTTP.Mock {
			status := m.StatusCode
			if status == 0 {
				status = m.Status
			}
			var body []byte
			if m.Base64 != "" {
				dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(o.ExpandString(m.Base64)))
				if err != nil {
					warns = append(warns, Warning{Source: src, Msg: fmt.Sprintf("mock %q skipped: invalid base64: %v", m.Match, err)})
					continue
				}
				body = dec
			} else if m.Text != nil {
				body = []byte(o.ExpandString(*m.Text))
			} else if m.Body != "" {
				body = []byte(o.ExpandString(m.Body))
			}
			var headers map[string]string
			if len(m.Headers) > 0 {
				headers = make(map[string]string, len(m.Headers))
				for k, v := range m.Headers {
					headers[k] = o.ExpandString(v)
				}
			}
			r, err := rewrite.NewMockRule(src, o.ExpandString(m.Match), status, headers, body)
			if err != nil {
				warns = append(warns, Warning{Source: src, Msg: "mock skipped: " + err.Error()})
				continue
			}
			e.Mocks = append(e.Mocks, r)
		}
		for _, sc := range o.HTTP.Script {
			code, err := resolveScript(loader, o, sc.Name)
			if err != nil {
				warns = append(warns, Warning{Source: src, Msg: fmt.Sprintf("script %q skipped: %v", sc.Name, err)})
				continue
			}
			arg := expandArguments(sc.Argument, o.Arguments)
			rule, err := rewrite.NewScriptRule(o.ExpandString(sc.Match), sc.Name, sc.Type, src, sc.RequireBody, sc.BinaryMode, sc.Timeout, sc.MaxSize, arg, code)
			if err != nil {
				warns = append(warns, Warning{Source: src, Msg: fmt.Sprintf("script %q skipped: %v", sc.Name, err)})
				continue
			}
			e.Scripts = append(e.Scripts, rule)
		}
	}
	return e, warns
}

var argPlaceholderRe = regexp.MustCompile(`\$\{args\.([A-Za-z0-9_.-]+)\}`)

func expandArgString(s string, specs map[string]ArgumentSpec) string {
	return argPlaceholderRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := argPlaceholderRe.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		spec, ok := specs[sub[1]]
		if !ok {
			return m
		}
		return formatArgDefault(spec.Default)
	})
}

func expandArguments(val any, specs map[string]ArgumentSpec) any {
	if val == nil || len(specs) == 0 {
		return val
	}
	switch v := val.(type) {
	case string:
		return expandArgString(v, specs)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			if s, ok := item.(string); ok {
				if sub := argPlaceholderRe.FindStringSubmatch(s); len(sub) == 2 && sub[0] == s {
					if spec, exists := specs[sub[1]]; exists {
						out[k] = spec.Default
						continue
					}
				}
			}
			out[k] = expandArguments(item, specs)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = expandArguments(item, specs)
		}
		return out
	default:
		return val
	}
}

func formatArgDefault(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case int, int64, uint64, float64:
		return fmt.Sprint(x)
	default:
		if b, err := json.Marshal(x); err == nil {
			return string(b)
		}
		return fmt.Sprint(x)
	}
}

func resolveScript(loader *script.Loader, o *Override, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("missing script name")
	}
	p, ok := o.ScriptProviders[name]
	if !ok {
		return "", fmt.Errorf("no script-providers entry")
	}
	if loader == nil {
		if strings.TrimSpace(p.Payload) != "" {
			return p.Payload, nil
		}
		return "", fmt.Errorf("script loader not configured")
	}
	return loader.Load(name, p)
}

func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			continue
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	return out
}
