# Contributing to `garden`

## Invariants

1. **Zero external dependencies in the root module:** `github.com/empijei/garden` must wrap only the Go standard library. Companion tooling and the report collector live in the nested `tools/` module (Go 1.26+, with `golang.org/x/tools` for the static analyzers).
2. **Domain-distinct sealed types:** Never expose raw `string` constructors for security-sensitive sinks; use an unexported `type stringConstant string` and isolate escape hatches in `legacyconversions` / `uncheckedconversions` via `internal/raw`.
3. **Three-layer verification:** Every hardened package should ship with:
   - Compile-fail negative tests (`internal/compiletest`)
   - Adversarial runtime tests (`go test -race ./...`)
   - Static enforcement rules & tests in `tools/gardenlint`

## Running All Checks

```bash
go vet ./...
go test -race ./...
(cd tools && go vet ./... && go test -race ./...)
```
