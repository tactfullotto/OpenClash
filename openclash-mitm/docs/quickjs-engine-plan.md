# QuickJS JavaScript Engine Replacement Plan (Archived)

> Status: **Archived / Deferred** (Pure-Go Goja + proxy optimization suite implemented first on 2026-12-16)
> Scope: `openclash-mitm/internal/script`

## 1. Motivation & Measured Goja Baseline

Even after fixing `$httpClient` gzip decompression, replacing JS `TextEncoder`/`TextDecoder` with native Go, zero-copy `$done` extraction, eager AST precompilation, bilateral TLS session resumption, `sync.Pool` buffers, and hybrid RE2 regex matching, **Goja (`github.com/dop251/goja`)** still hits a pure-Go interpreter ceiling on large Rollup/Webpack Stash bundles (such as `Biliverse/ADBlock` `response.bundle.js` at `1.0 MB` or `iRingo/WeatherKit` at `280 KB`):

| Metric (Ryzen 7 8745HS, 2 vCPU OpenWrt VM) | Goja (Pure-Go) | QuickJS Expected |
| :--- | :--- | :--- |
| 1 MB bundle cold top-level schema/class eval per request | `~100 – 130 ms` | `~10 – 20 ms` |
| gRPC Protobuf decode + filter + re-encode (`ViewReply`) | `~110 – 140 ms` | `~15 – 25 ms` |
| Large JSON Home Feed (`feed/index`, cache hit) | `~120 – 180 ms` | `~15 – 30 ms` |
| Peak per-request heap churn (GC pressure) | High (Goja object/closure allocs) | Low (isolated C/WASM arena) |

**Root Cause**: Standard Stash scripts bundle hundreds of `@protobuf-ts` message schemas and utility classes into a single top-level IIFE (`const ...; (async () => { ... $done($response) })()`). Even though `*goja.Program` caches parsed bytecode, every request creates a fresh `goja.Runtime` and re-evaluates all top-level class/schema definitions in an interpreted Go VM without JIT.

---

## 2. Candidate QuickJS Backends for OpenWrt Multi-Arch Builds

OpenClash distributes `openclash-mitm` across **20 Linux target architectures** in `.github/workflows/build_mitm.yml` (`amd64-v1/v2/v3`, `arm64`, `armv5/6/7/8`, `386`, `mips-hardfloat/softfloat`, `mipsle-hardfloat/softfloat`, `mips64`, `mips64le`, `riscv64`, `loong64`, `ppc64le`, `s390x`).

| Option | Build Requirements | Arch Coverage | Runtime Speed | Binary Size Delta | Trade-offs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **A. `quickjs-ng` via CGO + Zig CC** | `CGO_ENABLED=1`, `zig cc` static musl cross-compile in CI | 15+ major arches (check `mips`/`loong64` musl support; fallback to Goja on unsupported arches via build tags) | **Fastest (5x–10x vs Goja)** | `+0.6 – 1.2 MB` | Best latency & memory; requires CI matrix update and `//go:build quickjs` dual-backend fallback for niche MIPS targets. |
| **B. `modernc.org/quickjs` (ccgo transpiled pure Go)** | `CGO_ENABLED=0` | `amd64`, `arm64`, `arm`, `386`, `riscv64`, `loong64`, `s390x`, `ppc64le` (no `mips`/`mipsle`) | Medium (1.5x–3x vs Goja; transpiled C still runs in Go GC/stack) | `+2 – 4 MB` | Zero C toolchain needed, but slower than native C `quickjs-ng` and still needs Goja fallback for MIPS. |
| **C. `wazero` + `quickjs.wasm` (Pure-Go WASM)** | `CGO_ENABLED=0` | **All 20 architectures** (Wazero compiler on `amd64`/`arm64`, interpreter on `mips`/`armv7`) | Fast on `amd64`/`arm64` (3x–6x); slower on MIPS interpreter | `+1.5 – 2.5 MB` | Pure Go everywhere, strong sandboxing, higher per-call marshaling complexity for async `$httpClient` callbacks. |

**Recommended Primary Path**: **Option A (`quickjs-ng` C static library + Zig CC for `amd64`/`arm64`/`armv7`/`riscv64`)** behind Go build tags (`//go:build quickjs`), retaining **Goja (`//go:build !quickjs`)** as the zero-CGO fallback for legacy MIPS routers and local Windows `go test`.

---

## 3. Target Architecture (`internal/script`)

### 3.1 `Engine` Interface Abstraction
Decouple `Runner` from Goja by introducing an internal engine interface:

```go
type Engine interface {
    Precompile(rules []*rewrite.ScriptRule)
    Run(ctx context.Context, rule *rewrite.ScriptRule, in Input, host HostBridge) (Result, error)
    Close() error
}
```

Where `HostBridge` exposes the Stash APIs (`Store`, `HTTPClient`, `Log`, `Version`) uniformly to both `gojaEngine` and `quickjsEngine`.

### 3.2 Bytecode Precompilation (`JS_WriteObject` / `JS_ReadObject`)
- On `Precompile(rules)`, parse and compile each unique `rule.Code` once with `JS_Eval(..., JS_EVAL_FLAG_COMPILE_ONLY)` and serialize to immutable QuickJS bytecode (`JS_WriteObject(..., JS_WRITE_OBJ_BYTECODE)`).
- Cache `[]byte` bytecode keyed by script source hash (pruning stale entries on SIGHUP reload, mirroring `Runner.Precompile`).
- On each request, load bytecode directly with `JS_ReadObject` + `JS_EvalFunction`, skipping JS lexing/parsing completely.

### 3.3 Context Pooling & Isolation
- Maintain a bounded worker pool (matching `maxConcurrentScripts = 16`) of OS-locked goroutines (`runtime.LockOSThread()`), each owning a reusable `JSRuntime` (with `JS_SetMemoryLimit(rt, 32<<20)` and `JS_SetMaxStackSize(rt, 1<<20)`).
- Create a fresh `JSContext` per request inside the worker's `JSRuntime` (sub-millisecond in QuickJS) to guarantee strict per-request isolation of `$request`, `$response`, `globalThis`, and unhandled promises; run `JS_RunGC(rt)` periodically between requests.

### 3.4 Timeout, Interrupts & Async Event Loop
- Register `JS_SetInterruptHandler(rt, ...)` polling an `atomic.Bool` set by `context.WithTimeout` / `$done()` completion—replacing `goja.Runtime.Interrupt(...)` cleanly even inside tight `while (true) {}` loops.
- Drive microtasks (`JS_ExecutePendingJob`) and timers (`setTimeout`/`clearTimeout`) + `$httpClient` goroutine callbacks on the locked worker thread's select loop until `$done` fires or `ctx.Done()` cancels in-flight HTTP requests.

### 3.5 Zero-Copy Binary Bridge & Native Host Functions
- Expose `Uint8Array` / `ArrayBuffer` directly via `JS_NewArrayBufferCopy` and `JS_GetArrayBuffer` / `JS_GetTypedArrayBuffer` (with `byteOffset` + `byteLength`).
- Register native host `TextEncoder`, `TextDecoder`, `atob`, `btoa`, `URL`, `URLSearchParams`, `$persistentStore`, `$httpClient`, `$notification`, and level-gated `console.*`.

---

## 4. Compatibility & Rollout Verification Checklist

Before enabling QuickJS in release builds:
1. Run the full existing shared test suite (`internal/script/runtime_test.go`, `url_polyfill_test.go`, `internal/proxy/proxy_test.go`) against **both** `-tags=goja` and `-tags=quickjs`:
   - `$done()` abort, `$done({})` noop, `$done({ response })` short-circuit, `Uint8Array.subarray` zero-copy.
   - Case-insensitive `$request.headers` / `$response.headers` `Proxy` (`in`, `delete`, canonical updates).
   - `$httpClient` gzip/deflate decompression, `auto-redirect: false`, and cancellation on `$done()` / script timeout.
   - Infinite loop interruption (`while (true) {}`) under 100ms timeout.
   - `TextEncoder` / `TextDecoder` UTF-8, BOM, `subarray`, `DataView`, `fatal: true`.
2. Benchmark real-world Stash bundles (`Biliverse/ADBlock` `v0.7.5` JSON & gRPC, `iRingo/WeatherKit` `v3.3.2`, `BoxJS`) comparing Goja vs QuickJS P50/P95 latency and RSS memory under 16 concurrent requests on OpenWrt `linux-amd64-v1` and `linux-arm64`.
3. Update `.github/workflows/build_mitm.yml` and `release_mitm.yml` to build QuickJS-enabled binaries for supported targets while keeping Goja builds for targets without static musl C toolchains, logging engine backend (`engine=quickjs` vs `engine=goja`) in `openclash-mitm version`.
