package script

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dop251/goja"
	"github.com/dop251/goja_nodejs/eventloop"

	"github.com/vernesong/OpenClash/openclash-mitm/internal/rewrite"
)

var (
	byteSliceType   = reflect.TypeOf([]byte(nil))
	arrayBufferType = reflect.TypeOf(goja.ArrayBuffer{})
	proxyType       = reflect.TypeOf(goja.Proxy{})
	proxyPtrType    = reflect.TypeOf((*goja.Proxy)(nil))
	stringType      = reflect.TypeOf("")
)

const maxConcurrentScripts = 16

var polyfillProg = goja.MustCompile("polyfills.js", polyfillJS, false)

// ResultKind is how a script finished.
type ResultKind int

const (
	// ResultNoop means $done({}) — leave the message unchanged.
	ResultNoop ResultKind = iota
	// ResultAbort means $done() with no argument — interrupt the exchange.
	ResultAbort
	// ResultMutate means $done({...}) with fields to apply.
	ResultMutate
)

// DoneResponse is a synthetic response from a request script.
type DoneResponse struct {
	Status  int
	Headers http.Header
	Body    []byte
}

// Result is the outcome of running one script.
type Result struct {
	Kind     ResultKind
	URL      string
	Headers  http.Header // nil = unchanged
	Body     []byte      // nil = unchanged; empty slice may be intentional
	BodySet  bool
	Status   int // response scripts; 0 = unchanged
	Response *DoneResponse
}

// Input is the HTTP message passed into the script.
type Input struct {
	URL     string
	Method  string
	Headers http.Header
	Body    []byte
	// Response fields (response scripts only).
	Status      int
	RespHeaders http.Header
	RespBody    []byte
	HasResponse bool
}

// Runner executes Stash-compatible JavaScript rewrite scripts.
type Runner struct {
	Store      *Store
	HTTP       *HTTPClient
	Log        *slog.Logger
	Version    string
	SkipVerify bool

	sem       chan struct{}
	progCache sync.Map // string (code) -> *goja.Program
}

// NewRunner builds a script runner. storeDir and upstream may be empty.
func NewRunner(storeDir, upstream, version string, skipVerify bool, log *slog.Logger) (*Runner, error) {
	if log == nil {
		log = slog.Default()
	}
	var store *Store
	if storeDir != "" {
		s, err := NewStore(storeDir)
		if err != nil {
			return nil, err
		}
		store = s
	} else {
		store = &Store{data: map[string]string{}}
	}
	if version == "" {
		version = "dev"
	}
	return &Runner{
		Store:      store,
		HTTP:       newHTTPClient(upstream, skipVerify),
		Log:        log,
		Version:    version,
		SkipVerify: skipVerify,
		sem:        make(chan struct{}, maxConcurrentScripts),
	}, nil
}

func (r *Runner) compileProgram(name, code string) (*goja.Program, error) {
	if v, ok := r.progCache.Load(code); ok {
		return v.(*goja.Program), nil
	}
	prog, err := goja.Compile(name, code, false)
	if err != nil {
		return nil, err
	}
	r.progCache.Store(code, prog)
	return prog, nil
}

// Precompile compiles all unique script programs in rules ahead of live traffic
// and evicts cached programs no longer referenced after a reload.
func (r *Runner) Precompile(rules []*rewrite.ScriptRule) {
	if r == nil {
		return
	}
	keep := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		if rule == nil || rule.Code == "" {
			continue
		}
		keep[rule.Code] = struct{}{}
		if _, err := r.compileProgram(rule.Name, rule.Code); err != nil && r.Log != nil {
			r.Log.Warn("script precompile failed", "name", rule.Name, "err", err)
		}
	}
	r.progCache.Range(func(k, _ any) bool {
		if code, ok := k.(string); ok {
			if _, alive := keep[code]; !alive {
				r.progCache.Delete(k)
			}
		}
		return true
	})
}

// Run executes rule against in and returns the $done result.
func (r *Runner) Run(rule *rewrite.ScriptRule, in Input) (Result, error) {
	if rule == nil || rule.Code == "" {
		return Result{Kind: ResultNoop}, nil
	}
	prog, err := r.compileProgram(rule.Name, rule.Code)
	if err != nil {
		return Result{Kind: ResultNoop}, err
	}
	timeout := rule.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	if r.sem != nil {
		r.sem <- struct{}{}
		defer func() { <-r.sem }()
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	loop := eventloop.NewEventLoop(eventloop.EnableConsole(false))
	var (
		mu       sync.Mutex
		vmRef    *goja.Runtime
		done     Result
		doneOK   bool
		timedOut bool
		runErr   error
	)
	doneCh := make(chan struct{})
	finish := func(res Result) {
		mu.Lock()
		already := doneOK
		if !doneOK {
			done = res
			doneOK = true
		}
		mu.Unlock()
		if already {
			return
		}
		cancel()
		close(doneCh)
		loop.StopNoWait()
	}

	loop.Start()
	loop.RunOnLoop(func(vm *goja.Runtime) {
		mu.Lock()
		if timedOut || doneOK {
			mu.Unlock()
			return
		}
		vmRef = vm
		mu.Unlock()
		defer func() {
			if rec := recover(); rec != nil {
				mu.Lock()
				if runErr == nil {
					runErr = fmt.Errorf("script panic: %v", rec)
				}
				mu.Unlock()
				finish(Result{Kind: ResultNoop})
			}
		}()
		if err := r.install(ctx, vm, loop, rule, in, finish); err != nil {
			mu.Lock()
			if runErr == nil {
				runErr = err
			}
			mu.Unlock()
			finish(Result{Kind: ResultNoop})
			return
		}
		mu.Lock()
		stopped := timedOut || doneOK
		mu.Unlock()
		if stopped {
			return
		}
		if _, err := vm.RunProgram(prog); err != nil {
			mu.Lock()
			if runErr == nil {
				runErr = err
			}
			mu.Unlock()
			finish(Result{Kind: ResultNoop})
		}
	})

	timer := time.AfterFunc(timeout, func() {
		mu.Lock()
		already := doneOK
		v := vmRef
		if !already {
			timedOut = true
			if runErr == nil {
				runErr = fmt.Errorf("script timed out after %v", timeout)
			}
		}
		mu.Unlock()
		if !already {
			r.Log.Warn("script timed out", "name", rule.Name, "timeout", timeout)
			if v != nil {
				v.Interrupt("script timed out")
			}
			finish(Result{Kind: ResultNoop})
		}
	})
	<-doneCh
	timer.Stop()
	loop.Stop()

	mu.Lock()
	defer mu.Unlock()
	if runErr != nil {
		return Result{Kind: ResultNoop}, runErr
	}
	if !doneOK {
		return Result{Kind: ResultNoop}, errors.New("script did not call $done")
	}
	return done, nil
}

func (r *Runner) install(ctx context.Context, vm *goja.Runtime, loop *eventloop.EventLoop, rule *rewrite.ScriptRule, in Input, finish func(Result)) error {
	installPolyfills(vm)

	reqObj := vm.NewObject()
	_ = reqObj.Set("url", in.URL)
	_ = reqObj.Set("method", in.Method)
	_ = reqObj.Set("headers", headersToObject(vm, in.Headers))
	if rule.RequireBody {
		b := bodyToJS(vm, in.Body, rule.BinaryMode)
		_ = reqObj.Set("body", b)
		if rule.BinaryMode {
			_ = reqObj.Set("bodyBytes", b)
		}
	}
	if err := vm.Set("$request", reqObj); err != nil {
		return err
	}

	if in.HasResponse {
		respObj := vm.NewObject()
		_ = respObj.Set("status", in.Status)
		_ = respObj.Set("headers", headersToObject(vm, in.RespHeaders))
		if rule.RequireBody {
			b := bodyToJS(vm, in.RespBody, rule.BinaryMode)
			_ = respObj.Set("body", b)
			if rule.BinaryMode {
				_ = respObj.Set("bodyBytes", b)
			}
		}
		if err := vm.Set("$response", respObj); err != nil {
			return err
		}
	}

	scriptObj := vm.NewObject()
	_ = scriptObj.Set("name", rule.Name)
	_ = scriptObj.Set("type", rule.Phase.String())
	_ = scriptObj.Set("startTime", time.Now().UnixMilli())
	_ = vm.Set("$script", scriptObj)
	_ = vm.Set("$argument", argumentToJS(vm, rule.Argument))

	env := vm.NewObject()
	_ = env.Set("stash-build", r.Version)
	_ = env.Set("stash-version", r.Version)
	_ = env.Set("language", "en")
	_ = env.Set("system", "OpenClash")
	_ = vm.Set("$environment", env)

	_ = vm.Set("$done", func(call goja.FunctionCall) goja.Value {
		finish(parseDone(vm, rule, call))
		return goja.Undefined()
	})

	storeObj := vm.NewObject()
	_ = storeObj.Set("read", func(call goja.FunctionCall) goja.Value {
		key := ""
		if len(call.Arguments) > 0 && !goja.IsUndefined(call.Arguments[0]) && !goja.IsNull(call.Arguments[0]) {
			key = call.Arguments[0].String()
		} else {
			key = rule.Name
		}
		v, ok := r.Store.Read(key)
		if !ok {
			return goja.Null()
		}
		return vm.ToValue(v)
	})
	_ = storeObj.Set("write", func(call goja.FunctionCall) goja.Value {
		var value string
		key := rule.Name
		if len(call.Arguments) == 0 {
			return vm.ToValue(false)
		}
		if goja.IsNull(call.Arguments[0]) || goja.IsUndefined(call.Arguments[0]) {
			if len(call.Arguments) > 1 {
				key = call.Arguments[1].String()
			}
			return vm.ToValue(r.Store.Delete(key))
		}
		value = call.Arguments[0].String()
		if len(call.Arguments) > 1 && !goja.IsUndefined(call.Arguments[1]) && !goja.IsNull(call.Arguments[1]) {
			key = call.Arguments[1].String()
		}
		return vm.ToValue(r.Store.Write(value, key))
	})
	_ = vm.Set("$persistentStore", storeObj)

	notify := vm.NewObject()
	_ = notify.Set("post", func(call goja.FunctionCall) goja.Value {
		title, subtitle, body := "", "", ""
		if len(call.Arguments) > 0 {
			title = call.Arguments[0].String()
		}
		if len(call.Arguments) > 1 {
			subtitle = call.Arguments[1].String()
		}
		if len(call.Arguments) > 2 {
			body = call.Arguments[2].String()
		}
		r.Log.Info("notification", "title", title, "subtitle", subtitle, "body", body, "script", rule.Name)
		return goja.Undefined()
	})
	_ = vm.Set("$notification", notify)

	console := vm.NewObject()
	logFn := func(level slog.Level) func(goja.FunctionCall) goja.Value {
		return func(call goja.FunctionCall) goja.Value {
			if !r.Log.Enabled(ctx, level) {
				return goja.Undefined()
			}
			parts := make([]string, 0, len(call.Arguments))
			for _, a := range call.Arguments {
				parts = append(parts, stringifyJS(a))
			}
			r.Log.Log(ctx, level, "script", "name", rule.Name, "log", strings.Join(parts, " "))
			return goja.Undefined()
		}
	}
	_ = console.Set("log", logFn(slog.LevelInfo))
	_ = console.Set("info", logFn(slog.LevelInfo))
	_ = console.Set("warn", logFn(slog.LevelWarn))
	_ = console.Set("error", logFn(slog.LevelError))
	_ = console.Set("debug", logFn(slog.LevelDebug))
	_ = vm.Set("console", console)

	httpObj := vm.NewObject()
	for _, method := range []string{"get", "post", "put", "delete", "head", "options", "patch"} {
		m := method
		_ = httpObj.Set(m, func(call goja.FunctionCall) goja.Value {
			return r.bindHTTP(ctx, vm, loop, m, call)
		})
	}
	_ = vm.Set("$httpClient", httpObj)

	return nil
}

func (r *Runner) bindHTTP(ctx context.Context, vm *goja.Runtime, loop *eventloop.EventLoop, method string, call goja.FunctionCall) goja.Value {
	if len(call.Arguments) < 1 {
		return goja.Undefined()
	}
	opts := call.Arguments[0].Export()
	var cb goja.Callable
	if len(call.Arguments) > 1 {
		if fn, ok := goja.AssertFunction(call.Arguments[1]); ok {
			cb = fn
		}
	}
	go func() {
		resp, errMsg := r.HTTP.do(ctx, method, opts)
		if ctx.Err() != nil {
			return
		}
		loop.RunOnLoop(func(runtime *goja.Runtime) {
			if cb == nil || ctx.Err() != nil {
				return
			}
			if errMsg != "" {
				_, _ = cb(goja.Undefined(), runtime.ToValue(errMsg), goja.Null(), goja.Null())
				return
			}
			respObj := runtime.NewObject()
			_ = respObj.Set("status", resp.Status)
			hObj := runtime.NewObject()
			for k, v := range resp.Headers {
				_ = hObj.Set(k, v)
			}
			_ = respObj.Set("headers", wrapCaseInsensitiveHeaders(runtime, hObj))
			var data goja.Value
			switch b := resp.Body.(type) {
			case []byte:
				data = bytesToUint8Array(runtime, b)
			case string:
				data = runtime.ToValue(b)
			default:
				data = runtime.ToValue(fmt.Sprint(b))
			}
			_, _ = cb(goja.Undefined(), goja.Null(), respObj, data)
		})
	}()
	return goja.Undefined()
}

func unwrapJSObject(v goja.Value) (*goja.Object, bool) {
	for v != nil && !goja.IsUndefined(v) && !goja.IsNull(v) {
		et := v.ExportType()
		if et == proxyType || et == proxyPtrType {
			switch p := v.Export().(type) {
			case goja.Proxy:
				v = p.Target()
				continue
			case *goja.Proxy:
				if p == nil {
					return nil, false
				}
				v = p.Target()
				continue
			}
		}
		obj, ok := v.(*goja.Object)
		return obj, ok
	}
	return nil, false
}

func extractJSBytesView(v goja.Value) ([]byte, bool) {
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return nil, false
	}
	switch v.ExportType() {
	case arrayBufferType:
		if ab, ok := v.Export().(goja.ArrayBuffer); ok {
			return ab.Bytes(), true
		}
	case byteSliceType:
		if b, ok := v.Export().([]byte); ok {
			return b, true
		}
	}
	obj, ok := unwrapJSObject(v)
	if !ok {
		return nil, false
	}
	bufVal := obj.Get("buffer")
	if bufVal == nil || goja.IsUndefined(bufVal) || goja.IsNull(bufVal) {
		return nil, false
	}
	if bufVal.ExportType() != arrayBufferType {
		return nil, false
	}
	ab, ok := bufVal.Export().(goja.ArrayBuffer)
	if !ok {
		return nil, false
	}
	raw := ab.Bytes()
	off := 0
	ln := len(raw)
	if ov := obj.Get("byteOffset"); ov != nil && !goja.IsUndefined(ov) && !goja.IsNull(ov) {
		off = int(ov.ToInteger())
	}
	if lv := obj.Get("byteLength"); lv != nil && !goja.IsUndefined(lv) && !goja.IsNull(lv) {
		ln = int(lv.ToInteger())
	}
	if off < 0 || ln < 0 || off+ln > len(raw) {
		return nil, false
	}
	return raw[off : off+ln], true
}

func valueToBody(vm *goja.Runtime, v goja.Value, binaryPrefer bool) []byte {
	if view, ok := extractJSBytesView(v); ok {
		return append([]byte(nil), view...)
	}
	if v.ExportType() == stringType {
		return []byte(v.String())
	}
	return anyToBody(vm, unwrapProxy(v.Export()), binaryPrefer)
}

func parseDone(vm *goja.Runtime, rule *rewrite.ScriptRule, call goja.FunctionCall) Result {
	if len(call.Arguments) == 0 || goja.IsUndefined(call.Arguments[0]) {
		return Result{Kind: ResultAbort}
	}
	if goja.IsNull(call.Arguments[0]) {
		return Result{Kind: ResultNoop}
	}
	obj, ok := unwrapJSObject(call.Arguments[0])
	if !ok || obj.ClassName() != "Object" {
		// $done(non-object) treated as noop
		return Result{Kind: ResultNoop}
	}
	if len(obj.Keys()) == 0 {
		return Result{Kind: ResultNoop}
	}
	res := Result{Kind: ResultMutate}
	if uv := obj.Get("url"); uv != nil && !goja.IsUndefined(uv) && !goja.IsNull(uv) {
		if uv.ExportType() == stringType {
			res.URL = uv.String()
		}
	}
	if sv := obj.Get("status"); sv != nil && !goja.IsUndefined(sv) && !goja.IsNull(sv) {
		if st, ok := asInt(sv.Export()); ok {
			res.Status = st
		}
	}
	if hv := obj.Get("headers"); hv != nil && !goja.IsUndefined(hv) && !goja.IsNull(hv) {
		res.Headers = anyToHeader(hv.Export())
	}
	if bv := obj.Get("body"); bv != nil && !goja.IsUndefined(bv) && !goja.IsNull(bv) {
		res.Body = valueToBody(vm, bv, rule.BinaryMode)
		res.BodySet = true
	} else if bbv := obj.Get("bodyBytes"); bbv != nil && !goja.IsUndefined(bbv) && !goja.IsNull(bbv) {
		res.Body = valueToBody(vm, bbv, true)
		res.BodySet = true
	}
	if rv := obj.Get("response"); rv != nil && !goja.IsUndefined(rv) && !goja.IsNull(rv) {
		if robj, ok := unwrapJSObject(rv); ok && robj.ClassName() == "Object" {
			dr := &DoneResponse{Status: http.StatusOK, Headers: make(http.Header)}
			if sv := robj.Get("status"); sv != nil && !goja.IsUndefined(sv) && !goja.IsNull(sv) {
				if st, ok := asInt(sv.Export()); ok {
					dr.Status = st
				}
			}
			if hv := robj.Get("headers"); hv != nil && !goja.IsUndefined(hv) && !goja.IsNull(hv) {
				dr.Headers = anyToHeader(hv.Export())
			}
			if bv := robj.Get("body"); bv != nil && !goja.IsUndefined(bv) && !goja.IsNull(bv) {
				dr.Body = valueToBody(vm, bv, rule.BinaryMode)
			} else if bbv := robj.Get("bodyBytes"); bbv != nil && !goja.IsUndefined(bbv) && !goja.IsNull(bbv) {
				dr.Body = valueToBody(vm, bbv, true)
			}
			res.Response = dr
		}
	}
	return res
}

func headersToObject(vm *goja.Runtime, h http.Header) goja.Value {
	obj := vm.NewObject()
	for k, vs := range h {
		if len(vs) == 1 {
			_ = obj.Set(k, vs[0])
		} else if len(vs) > 1 {
			_ = obj.Set(k, vs)
		}
	}
	return wrapCaseInsensitiveHeaders(vm, obj)
}

func wrapCaseInsensitiveHeaders(vm *goja.Runtime, obj *goja.Object) goja.Value {
	if fn, ok := goja.AssertFunction(vm.Get("__ciHeaders")); ok {
		if wrapped, err := fn(goja.Undefined(), obj); err == nil && wrapped != nil {
			return wrapped
		}
	}
	return obj
}

func unwrapProxy(v any) any {
	for {
		switch p := v.(type) {
		case goja.Proxy:
			t := p.Target()
			if t == nil {
				return nil
			}
			v = t.Export()
		case *goja.Proxy:
			if p == nil || p.Target() == nil {
				return nil
			}
			v = p.Target().Export()
		default:
			return v
		}
	}
}

func bodyToJS(vm *goja.Runtime, body []byte, binary bool) goja.Value {
	if binary {
		return bytesToUint8Array(vm, body)
	}
	if body == nil {
		return goja.Null()
	}
	if utf8.Valid(body) {
		return vm.ToValue(string(body))
	}
	return bytesToUint8Array(vm, body)
}

func bytesToUint8Array(vm *goja.Runtime, b []byte) goja.Value {
	cp := make([]byte, len(b))
	copy(cp, b)
	ctor, ok := goja.AssertConstructor(vm.Get("Uint8Array"))
	if !ok {
		return vm.ToValue(cp)
	}
	ab := vm.NewArrayBuffer(cp)
	arr, err := ctor(nil, vm.ToValue(ab))
	if err != nil || arr == nil {
		return vm.ToValue(cp)
	}
	return arr
}

func anyToHeader(v any) http.Header {
	h := make(http.Header)
	switch m := unwrapProxy(v).(type) {
	case map[string]any:
		for k, val := range m {
			switch vv := val.(type) {
			case string:
				h.Set(k, vv)
			case []string:
				for _, item := range vv {
					h.Add(k, item)
				}
			case []any:
				for _, item := range vv {
					h.Add(k, fmt.Sprint(item))
				}
			default:
				h.Set(k, fmt.Sprint(vv))
			}
		}
	case map[string]string:
		for k, val := range m {
			h.Set(k, val)
		}
	}
	return h
}

func anyToBody(vm *goja.Runtime, v any, binaryPrefer bool) []byte {
	switch b := v.(type) {
	case string:
		return []byte(b)
	case []byte:
		return append([]byte(nil), b...)
	case goja.ArrayBuffer:
		return b.Bytes()
	case []any:
		out := make([]byte, 0, len(b))
		for _, x := range b {
			if n, ok := asInt(x); ok {
				out = append(out, byte(n))
			}
		}
		return out
	default:
		// Uint8Array export is often map[string]any or a typed slice
		if o, ok := v.(map[string]any); ok {
			if buf, ok := o["buffer"]; ok {
				return anyToBody(vm, buf, true)
			}
		}
		// try JSON for objects/arrays (common in scripts)
		if binaryPrefer {
			if s, ok := v.(string); ok {
				return []byte(s)
			}
		}
		jb, err := json.Marshal(v)
		if err == nil {
			return jb
		}
		return []byte(fmt.Sprint(v))
	}
}

func argumentToJS(vm *goja.Runtime, arg any) goja.Value {
	if arg == nil {
		return goja.Undefined()
	}
	return goToJSValue(vm, arg)
}

func goToJSValue(vm *goja.Runtime, v any) goja.Value {
	if v == nil {
		return goja.Null()
	}
	switch x := v.(type) {
	case map[string]any:
		obj := vm.NewObject()
		for k, item := range x {
			_ = obj.Set(k, goToJSValue(vm, item))
		}
		return obj
	case map[any]any:
		obj := vm.NewObject()
		for k, item := range x {
			_ = obj.Set(fmt.Sprint(k), goToJSValue(vm, item))
		}
		return obj
	case []any:
		elems := make([]any, len(x))
		for i, item := range x {
			elems[i] = goToJSValue(vm, item)
		}
		return vm.NewArray(elems...)
	case []string:
		elems := make([]any, len(x))
		for i, item := range x {
			elems[i] = item
		}
		return vm.NewArray(elems...)
	default:
		return vm.ToValue(v)
	}
}

func stringifyJS(v goja.Value) string {
	if v == nil || goja.IsUndefined(v) {
		return "undefined"
	}
	if goja.IsNull(v) {
		return "null"
	}
	exp := unwrapProxy(v.Export())
	switch t := exp.(type) {
	case string:
		return t
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return fmt.Sprint(t)
		}
		return string(b)
	}
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

func encodeIntoUTF8(src string, dest []byte) (written, read int) {
	for _, r := range src {
		rl := utf8.RuneLen(r)
		if rl < 0 {
			r = utf8.RuneError
			rl = utf8.RuneLen(r)
		}
		if written+rl > len(dest) {
			break
		}
		utf8.EncodeRune(dest[written:], r)
		written += rl
		if r > 0xFFFF {
			read += 2
		} else {
			read++
		}
	}
	return written, read
}

func decodeLossyUTF8(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			sb.WriteRune('\uFFFD')
		} else {
			sb.WriteRune(r)
		}
		b = b[size:]
	}
	return sb.String()
}

func installPolyfills(vm *goja.Runtime) {
	_ = vm.Set("atob", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 {
			return vm.ToValue("")
		}
		b, err := base64.StdEncoding.DecodeString(call.Arguments[0].String())
		if err != nil {
			panic(vm.NewTypeError("atob: invalid base64"))
		}
		return vm.ToValue(string(b))
	})
	_ = vm.Set("btoa", func(call goja.FunctionCall) goja.Value {
		if len(call.Arguments) == 0 {
			return vm.ToValue("")
		}
		return vm.ToValue(base64.StdEncoding.EncodeToString([]byte(call.Arguments[0].String())))
	})
	_ = vm.Set("TextEncoder", func(call goja.ConstructorCall) *goja.Object {
		_ = call.This.Set("encoding", "utf-8")
		_ = call.This.Set("encode", func(fc goja.FunctionCall) goja.Value {
			if len(fc.Arguments) == 0 || goja.IsUndefined(fc.Arguments[0]) {
				return bytesToUint8Array(vm, nil)
			}
			return bytesToUint8Array(vm, []byte(fc.Arguments[0].String()))
		})
		_ = call.This.Set("encodeInto", func(fc goja.FunctionCall) goja.Value {
			src := ""
			if len(fc.Arguments) > 0 && !goja.IsUndefined(fc.Arguments[0]) {
				src = fc.Arguments[0].String()
			}
			var dest []byte
			if len(fc.Arguments) > 1 {
				dest, _ = extractJSBytesView(fc.Arguments[1])
			}
			written, read := encodeIntoUTF8(src, dest)
			res := vm.NewObject()
			_ = res.Set("read", read)
			_ = res.Set("written", written)
			return res
		})
		return nil
	})
	_ = vm.Set("TextDecoder", func(call goja.ConstructorCall) *goja.Object {
		label := "utf-8"
		if len(call.Arguments) > 0 && !goja.IsUndefined(call.Arguments[0]) && !goja.IsNull(call.Arguments[0]) {
			label = strings.ToLower(strings.TrimSpace(call.Arguments[0].String()))
		}
		fatal := false
		ignoreBOM := false
		if len(call.Arguments) > 1 && !goja.IsUndefined(call.Arguments[1]) && !goja.IsNull(call.Arguments[1]) {
			if opts, ok := unwrapJSObject(call.Arguments[1]); ok {
				if fv := opts.Get("fatal"); fv != nil && !goja.IsUndefined(fv) {
					fatal = fv.ToBoolean()
				}
				if bv := opts.Get("ignoreBOM"); bv != nil && !goja.IsUndefined(bv) {
					ignoreBOM = bv.ToBoolean()
				}
			}
		}
		_ = call.This.Set("encoding", label)
		_ = call.This.Set("fatal", fatal)
		_ = call.This.Set("ignoreBOM", ignoreBOM)
		_ = call.This.Set("decode", func(fc goja.FunctionCall) goja.Value {
			if len(fc.Arguments) == 0 || goja.IsUndefined(fc.Arguments[0]) || goja.IsNull(fc.Arguments[0]) {
				return vm.ToValue("")
			}
			b, ok := extractJSBytesView(fc.Arguments[0])
			if !ok {
				b = anyToBody(vm, unwrapProxy(fc.Arguments[0].Export()), true)
			}
			if !ignoreBOM && len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
				b = b[3:]
			}
			if utf8.Valid(b) {
				return vm.ToValue(string(b))
			}
			if fatal {
				panic(vm.NewTypeError("TextDecoder: invalid UTF-8"))
			}
			return vm.ToValue(decodeLossyUTF8(b))
		})
		return nil
	})

	_, _ = vm.RunProgram(polyfillProg)
}

const polyfillJS = `
(function(g) {
  g.__ciHeaders = function(obj) {
    if (!obj || typeof obj !== 'object') return obj;
    if (typeof Proxy === 'undefined') return obj;
    function findKey(target, prop) {
      if (typeof prop !== 'string') return null;
      if (Object.prototype.hasOwnProperty.call(target, prop)) return prop;
      var lp = prop.toLowerCase();
      var keys = Object.keys(target);
      for (var i = 0; i < keys.length; i++) {
        if (keys[i].toLowerCase() === lp) return keys[i];
      }
      return null;
    }
    return new Proxy(obj, {
      get: function(target, prop) {
        var k = findKey(target, prop);
        if (k !== null) return target[k];
        return Reflect.get(target, prop, target);
      },
      set: function(target, prop, value) {
        var k = findKey(target, prop);
        if (k !== null) {
          target[k] = value;
          return true;
        }
        target[prop] = value;
        return true;
      },
      has: function(target, prop) {
        if (findKey(target, prop) !== null) return true;
        return prop in target;
      },
      deleteProperty: function(target, prop) {
        var k = findKey(target, prop);
        if (k !== null) return delete target[k];
        return delete target[prop];
      }
    });
  };
  if (typeof g.URLSearchParams === 'undefined') {
    g.URLSearchParams = function URLSearchParams(init) {
      this._list = [];
      var self = this;
      function appendPair(k, v) {
        self._list.push([String(k), String(v)]);
      }
      if (typeof init === 'string') {
        var q = init.charAt(0) === '?' ? init.slice(1) : init;
        if (q) q.split('&').forEach(function(pair) {
          if (!pair) return;
          var i = pair.indexOf('=');
          var k = i < 0 ? pair : pair.slice(0, i);
          var v = i < 0 ? '' : pair.slice(i + 1);
          try { k = decodeURIComponent(k.replace(/\+/g, ' ')); } catch (e) {}
          try { v = decodeURIComponent(v.replace(/\+/g, ' ')); } catch (e) {}
          appendPair(k, v);
        });
      } else if (Array.isArray(init)) {
        for (var j = 0; j < init.length; j++) {
          if (init[j] && init[j].length >= 2) appendPair(init[j][0], init[j][1]);
        }
      } else if (init instanceof g.URLSearchParams) {
        init.forEach(function(v, k) { appendPair(k, v); });
      } else if (init && typeof init === 'object') {
        Object.keys(init).forEach(function(k) { appendPair(k, init[k]); });
      }
    };
    Object.defineProperty(g.URLSearchParams.prototype, 'size', {
      get: function() { return this._list.length; }
    });
    g.URLSearchParams.prototype.get = function(k) {
      k = String(k);
      for (var i = 0; i < this._list.length; i++) {
        if (this._list[i][0] === k) return this._list[i][1];
      }
      return null;
    };
    g.URLSearchParams.prototype.getAll = function(k) {
      k = String(k);
      var out = [];
      for (var i = 0; i < this._list.length; i++) {
        if (this._list[i][0] === k) out.push(this._list[i][1]);
      }
      return out;
    };
    g.URLSearchParams.prototype.has = function(k, v) {
      k = String(k);
      var checkV = arguments.length > 1 && v !== undefined;
      var sv = checkV ? String(v) : '';
      for (var i = 0; i < this._list.length; i++) {
        if (this._list[i][0] === k && (!checkV || this._list[i][1] === sv)) return true;
      }
      return false;
    };
    g.URLSearchParams.prototype.set = function(k, v) {
      k = String(k); v = String(v);
      var found = false;
      var next = [];
      for (var i = 0; i < this._list.length; i++) {
        if (this._list[i][0] === k) {
          if (!found) {
            next.push([k, v]);
            found = true;
          }
        } else {
          next.push(this._list[i]);
        }
      }
      if (!found) next.push([k, v]);
      this._list = next;
    };
    g.URLSearchParams.prototype.append = function(k, v) {
      this._list.push([String(k), String(v)]);
    };
    g.URLSearchParams.prototype.delete = function(k, v) {
      k = String(k);
      var checkV = arguments.length > 1 && v !== undefined;
      var sv = checkV ? String(v) : '';
      this._list = this._list.filter(function(p) {
        return !(p[0] === k && (!checkV || p[1] === sv));
      });
    };
    g.URLSearchParams.prototype.sort = function() {
      this._list.sort(function(a, b) {
        return a[0] < b[0] ? -1 : (a[0] > b[0] ? 1 : 0);
      });
    };
    g.URLSearchParams.prototype.forEach = function(cb, thisArg) {
      var snap = this._list.slice();
      for (var i = 0; i < snap.length; i++) {
        cb.call(thisArg, snap[i][1], snap[i][0], this);
      }
    };
    function makeIter(items) {
      var idx = 0;
      var it = {
        next: function() {
          if (idx < items.length) return { value: items[idx++], done: false };
          return { value: undefined, done: true };
        }
      };
      if (typeof Symbol !== 'undefined' && Symbol.iterator) {
        it[Symbol.iterator] = function() { return it; };
      }
      return it;
    }
    g.URLSearchParams.prototype.keys = function() {
      return makeIter(this._list.map(function(p) { return p[0]; }));
    };
    g.URLSearchParams.prototype.values = function() {
      return makeIter(this._list.map(function(p) { return p[1]; }));
    };
    g.URLSearchParams.prototype.entries = function() {
      return makeIter(this._list.map(function(p) { return [p[0], p[1]]; }));
    };
    if (typeof Symbol !== 'undefined' && Symbol.iterator) {
      g.URLSearchParams.prototype[Symbol.iterator] = g.URLSearchParams.prototype.entries;
    }
    g.URLSearchParams.prototype.toString = function() {
      var out = [];
      for (var i = 0; i < this._list.length; i++) {
        out.push(encodeURIComponent(this._list[i][0]) + '=' + encodeURIComponent(this._list[i][1]));
      }
      return out.join('&');
    };
  }
  if (typeof g.URL === 'undefined') {
    g.URL = function URL(url, base) {
      url = String(url || '');
      if (base) {
        var b = new g.URL(String(base));
        if (url.charAt(0) === '/') url = b.protocol + '//' + b.host + url;
        else if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(url)) {
          var path = b.pathname.replace(/\/[^\/]*$/, '/');
          url = b.protocol + '//' + b.host + path + url;
        }
      }
      var m = String(url).match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)(\/\/)?([^\/?#]*)(\/[^?#]*)?(\?[^#]*)?(#.*)?$/);
      if (!m) throw new TypeError('Invalid URL: ' + url);
      this.protocol = m[1];
      this.username = '';
      this.password = '';
      var authHost = m[3] || '';
      var at = authHost.lastIndexOf('@');
      if (at >= 0) {
        var auth = authHost.slice(0, at);
        authHost = authHost.slice(at + 1);
        var colon = auth.indexOf(':');
        if (colon >= 0) { this.username = auth.slice(0, colon); this.password = auth.slice(colon + 1); }
        else this.username = auth;
      }
      this.host = authHost;
      var h = authHost.match(/^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/);
      this.hostname = h ? h[1] : authHost;
      this.port = h && h[2] ? h[2] : '';
      this.pathname = m[4] || '/';
      this.search = m[5] || '';
      this.hash = m[6] || '';
      this.origin = this.protocol + '//' + this.host;
      var self = this;
      var params = new g.URLSearchParams(this.search);
      Object.defineProperty(this, 'searchParams', {
        get: function() { return params; }
      });
      var syncSearch = function() {
        var q = params.toString();
        self.search = q ? ('?' + q) : '';
      };
      var _set = params.set.bind(params);
      var _append = params.append.bind(params);
      var _del = params.delete.bind(params);
      var _sort = params.sort.bind(params);
      params.set = function(k, v) { _set(k, v); syncSearch(); };
      params.append = function(k, v) { _append(k, v); syncSearch(); };
      params.delete = function(k, v) { arguments.length > 1 ? _del(k, v) : _del(k); syncSearch(); };
      params.sort = function() { _sort(); syncSearch(); };
    };
    g.URL.prototype.toString = function() {
      return this.protocol + '//' + this.host + this.pathname + this.search + this.hash;
    };
    g.URL.prototype.toJSON = function() { return this.toString(); };
    Object.defineProperty(g.URL.prototype, 'href', {
      get: function() { return this.toString(); },
      set: function(v) {
        var u = new g.URL(String(v));
        this.protocol = u.protocol; this.host = u.host; this.hostname = u.hostname;
        this.port = u.port; this.pathname = u.pathname; this.search = u.search;
        this.hash = u.hash; this.origin = u.origin; this.username = u.username; this.password = u.password;
      }
    });
  }
})(typeof globalThis !== 'undefined' ? globalThis : this);
`
