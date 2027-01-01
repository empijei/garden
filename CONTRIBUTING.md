# Contributing to `garden`

## Invariants

1. **Zero external dependencies in the root module:** `github.com/empijei/garden` and `tools/reporting/` must wrap only the Go standard library. Tooling requiring `golang.org/x/tools` lives under `tools/`.
2. **Domain-distinct sealed types:** Never expose raw `string` constructors for security-sensitive sinks; use an unexported `type stringConstant string` and isolate escape hatches in `legacyconversions` / `uncheckedconversions` via `internal/raw`.
3. **Three-layer verification:** Every hardened package should ship with:
   - Compile-fail negative tests (`internal/compiletest`)
   - Adversarial runtime tests (`go test -race ./...`)
   - Static enforcement rules & tests in `tools/gardenlint`

## Running All Checks

```bash
make vet
make test
```
