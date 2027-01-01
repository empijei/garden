# Garden Usability & Adoption TODO

Tracks all fixes needed to make `github.com/empijei/garden` genuinely usable and adoptable in real-world Go codebases, including hardened `os.Setenv` and the `garden/flag` package.

## 1. Packaging & Build Hygiene
- [x] Remove local `replace github.com/empijei/garden => ..` directive from `cmd/go.mod` so remote `go install` works
- [x] Align Go version requirements between `cmd/go.mod`, root `go.mod`, and `README.md` (core library Go 1.25+, `cmd/` Go 1.26+ due to `golang.org/x/tools v0.54.0`)

## 2. Core Package Bug Fixes & API Gaps
- [x] `crypto/tls`: Export `CloneStdConfig()`, add `ClientHelloInfo`, `SetGetCertificate`, `SetGetConfigForClient`, `SetVerifyPeerCertificate`, `Server`, `Client`, and `DialWithDialer`
- [x] `net/http`: Change `Server.SetTLSConfig` to accept `*garden/crypto/tls.Config` instead of stdlib `*crypto/tls.Config`
- [x] `net/http`: Add `WriteBytes`, `Stream`, and `WriteDownload` safe helpers (rejecting active/scriptable MIME types and sanitizing filenames)
- [x] `net/http`: Add `NewAPIServer` and `NewServerWithOptions` (`WithSecurityHeaders`, `WithCrossOriginProtection`, `WithoutSecurityHeaders`, `WithoutCrossOriginProtection`)
- [x] `net/http`: Re-export full HTTP status codes, safe stdlib helpers (`CanonicalHeaderKey`, `DetectContentType`, `ParseHTTPVersion`, `ReadRequest`, `ReadResponse`, `ServeContent`, `NotFound`, `NotFoundHandler`, `RedirectHandler`, `CookieJar`, `NoBody`, standard errors), and `Server.SetBaseContext`/`SetConnContext`/`SetErrorLog`/`Unwrap` + `Client.Unwrap`
- [x] `html/template`: Fix `convertData` to properly handle nested structs/slices/maps containing `Trusted*` fields and promote embedded struct fields when projecting to a map, while preserving methods on structs without `Trusted*` fields
- [x] `os/exec`: Replace hardcoded Unix `PATH=/usr/bin:/bin` with cross-platform `defaultSafePath()` helper and add `StdinPipe`, `StdoutPipe`, `StderrPipe`
- [x] `encoding/xml`: Replace naive `bytes.Contains` DOCTYPE/ENTITY check with token-based `stdxml.Directive` inspection so literal text/CDATA does not trigger false positives

## 3. Hardened `os.Setenv` & `garden/os` Stdlib Parity
- [x] Add `raw.TrustedEnvValue` hook in `internal/raw`
- [x] Add sealed `os.TrustedEnvValue` type and `EnvValueFromConstant`
- [x] Add `os.Setenv(key stringConstant, value TrustedEnvValue) error` rejecting invalid/dangerous loader/shell keys (`LD_*`, `DYLD_*`, `BASH_ENV`, etc.) and NUL bytes
- [x] Add `os.Unsetenv(key stringConstant) error`
- [x] Add `os/legacyconversions.RiskilyAssumeTrustedEnvValue` and `os/uncheckedconversions.TrustedEnvValueFromStringKnownToSatisfyTypeContract`
- [x] Add safe stdlib re-exports & `TrustedPath` wrappers (`Environ`, `Executable`, `Getwd`, `Getpid`, `Getppid`, `Getuid`, `Geteuid`, `Getgid`, `Getegid`, `Hostname`, `TempDir`, `UserCacheDir`, `UserConfigDir`, `UserHomeDir`, `Pipe`, `IsExist`, `IsNotExist`, `IsPermission`, `IsTimeout`, `SameFile`, `DirFS`, `ReadDir`, `Lstat`, `Remove`, `RemoveAll`, `Rename`, `Create`, `OpenFile`, and `Root.Unwrap`/`RemoveAll`/`Rename`)
- [x] Add runtime and compile-fail tests for `os.Setenv` and `TrustedEnvValue`

## 4. New `garden/flag` Package with Safe String Option
- [x] Create `flag/flag.go` re-exporting safe stdlib `flag` symbols
- [x] Add sealed `SafeStringValue` (`flag.Getter`) rejecting invalid UTF-8, NUL bytes, ASCII control chars, and values exceeding `DefaultMaxSafeStringLen` (4096)
- [x] Add `SafeStringFromConstant`, `SafeString`, `SafeStringVar`, `SafeEnum`, `SafeEnumVar`, and `SafeStringOn`/`SafeStringVarOn`/`SafeEnumOn`/`SafeEnumVarOn`
- [x] Create `flag/flag_test.go` with valid parsing, adversarial payload, and compile-fail negative tests

## 5. Remaining Stdlib Parity & Interop
- [x] `database/sql`: Add `(*DB).Begin`, `(*Tx).Stmt`, `(*Tx).StmtContext`, `(*DB).Unwrap`
- [x] `net`: Re-export `Listen`, `ListenTCP`, `ListenUDP`, `ResolveTCPAddr`, `ResolveUDPAddr`, `ResolveIPAddr`, `TCPConn`, `UDPConn`, `TCPListener`, `Pipe`, `Interfaces`, `InterfaceAddrs`, `Resolver`, `DefaultResolver`, `LookupHost`, `LookupIP`, `LookupAddr`, `LookupCNAME`, `LookupTXT`, `LookupSRV`, `ErrClosed`
- [x] `log/slog`: Re-export `Default`, `SetDefault`, `Debug`, `DebugContext`, `Info`, `InfoContext`, `Warn`, `WarnContext`, `Error`, `ErrorContext`, `Log`, `LogAttrs`, `With`, `NewLogLogger`, `Source`, `AnyValue`, `BoolValue`, `DurationValue`, `Float64Value`, `IntValue`, `Int64Value`, `TimeValue`, `Uint64Value`, `TextHandler`, `JSONHandler`
- [x] `encoding/json`: Refactor `NewDecoder`/`NewDecoderWithLimit` to use streaming `byteLimitReader` (no upfront `io.ReadAll`), add `UnmarshalAllowUnknown`, re-export `Compact`, `Indent`, `HTMLEscape`, `SyntaxError`, `UnmarshalTypeError`, `MarshalerError`, `InvalidUnmarshalError`
- [x] `fmt`: Re-export `Append`, `Appendln`; add `Appendf` and `Scanf`

## 6. `cmd/gardenlint` Configurability & Baseline Ratchet
- [x] Add `"flag"` -> `github.com/empijei/garden/flag` to `ReplacedStdlib`
- [x] Allow `WriteBytes`, `Stream`, `WriteDownload` in `isAllowedResponseWriterCallee`
- [x] Add `-allow-stdlib` flag supporting bare stdlib names or `pkgPath=stdlib1|stdlib2` rules
- [x] Add `-baseline` flag loading `.garden-baseline.json` to ratchet `legacyconversions` and `uncheckedconversions` per `(file, package, function)` quota with actionable diagnostics
- [x] Add `analysistest` coverage for `flag`, new HTTP helpers, `-allow-stdlib`, and `-baseline`

## 7. `cmd/gardenmigrate` Coverage & Baseline Output
- [x] Expand `migratableImports` to cover all safe/rewritable packages (skipping `net/url` per file if incompatible `url.Parse`/`ParseRequestURI` calls are present)
- [x] Add call-site rewrites for `os.Create`, `os.OpenFile`, `os.Remove`, `os.RemoveAll`, `os.Rename`, `os.ReadDir`, `os.Lstat`, `os.Setenv`, `html/template`, and `text/template`
- [x] Add `-write-baseline` flag to `gardenmigrate burndown` to generate `.garden-baseline.json` compatible with `gardenlint -baseline`
- [x] Expand `cmd/gardenmigrate/migrate_test.go` to test new rewrites and baseline output

## 8. Verification
- [x] `go test -race ./...` passes in root module
- [x] `go test -race ./...` passes in `cmd/` module
- [x] `go test -race ./...` passes in `reporting/` module
