# Garden Completeness & Hardening Plan (`TODO_3`)

Actionable checklist of security hardening fixes, static-analysis bypass closures, missing stdlib surfaces, migration/governance tooling (`ENDGAME_FANTASY.md`), and verification/infrastructure improvements identified in the repository completeness analysis.

---

## 1. Security Hardening & Bug Fixes in Existing Packages

### 1.1 `net/http` & `net/url`
- [x] **Close Open Redirect via `TrustedURL` conflation** (`net/http/http.go`, `net/url/url.go`):
  - Added `http.RedirectSameOrigin` and `http.RedirectAllowlistedHost` (with userinfo rejection) and documented open-redirect guidance on `http.Redirect`.
- [x] **Wire `garden/crypto/tls.Config` into `garden/net/http`** (`net/http/http.go`):
  - `Server.SetTLSConfig` and `Client.SetTLSConfig` accept `*garden/crypto/tls.Config`; `Client` defaults to TLS 1.3; added `Server.ServeTLS`; `CheckRedirect` strips `Proxy-Authorization` in addition to `Authorization` and `Cookie`.
- [x] **Improve `SecurityHeaders` ergonomics** (`net/http/http.go`):
  - Added per-header `Disable*()` methods (`DisableCSP`, `DisableCOOP`, `DisableCOEP`, `DisableCORP`, `DisableHSTS`, `DisableFrameOptions`, `DisableReferrerPolicy`, `DisablePermissionsPolicy`) and stripped `upgrade-insecure-requests` in Report-Only CSP.
- [x] **Harden `net/http/pprof`** (`net/http/pprof/pprof.go`):
  - Stream CPU profiles and execution traces directly to `w`, allow bounded `POST` on `/debug/pprof/symbol`, and sanitize `Content-Disposition` filenames.
- [x] **Expand `net/http/httputil.ReverseProxy`** (`net/http/httputil/httputil.go`):
  - Added `SetErrorHandler`, `SetModifyResponse`, `SetFlushInterval`, and `SetBufferPool`.

### 1.2 `net` & `crypto/tls`
- [x] **Fix `SafeDialer` data race** (`net/net.go`):
  - Guarded `allowed`, `blocked`, and `timeout` with `sync.RWMutex`.
- [x] **Expand IPv6/IPv4 SSRF blocklist** (`net/net.go`):
  - Added NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), and reserved IPv4/IPv6 ranges (`192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, `100::/64`, `2001:db8::/32`).
- [x] **Route `crypto/tls.DialContext` through `garden/net.SafeDialer`** (`crypto/tls/tls.go`):
  - Routed `DialContext` through `DialContextWithSafeDialer` + `garden/net.NewDialer()`, and added `SetVerifyConnection`.

### 1.3 `html/template` & `text/template`
- [x] **Fix nested struct/slice/map translation and cycle handling in `convertData`** (`html/template/template.go`):
  - Propagated `changed` for nested structs/slices/maps, added cycle tracking (`visiting map[uintptr]bool`), enforced `ErrNilTemplate` checks, added `Must`/`Clone`/`Lookup` (and `RenderTemplate` + `ErrNilTemplate` in `text/template`).

### 1.4 `crypto/rsa` & `crypto/x509`
- [x] **Validate hash in `rsa.EncryptOAEP` / `DecryptOAEP`** (`crypto/rsa/rsa.go`):
  - Reject `nil` and `< 256`-bit hashes in `EncryptOAEP`/`DecryptOAEP`.
- [x] **Validate full verified chain in `x509.Verify`** (`crypto/x509/x509.go`):
  - Validate leaf and all intermediates for weak signature algorithms and `< 2048`-bit RSA keys; check signing key size in `CreateCertificate`.

### 1.5 `log/slog`
- [x] **Sanitize `KindAny` values and Unicode control/bidi characters** (`log/slog/slog.go`):
  - Sanitized `error` and `fmt.Stringer` `KindAny` values and extended `SanitizeString` to escape C1 controls, Unicode line/paragraph separators, and bidi overrides.
- [x] **Implement `encoding.TextMarshaler` on `Secret[T]`** (`log/slog/slog.go`):
  - Added `MarshalText() ([]byte, error)` returning `"[REDACTED]"`.

### 1.6 `os`, `os/exec`, `archive/*`, `encoding/xml`
- [x] **Harden `os/exec` environment & pipe support** (`os/exec/exec.go`):
  - Expanded `dangerousExactEnvKeys` and exposed `StdinPipe`, `StdoutPipe`, `StderrPipe`, and `SetCancel`.
- [x] **Expand `os.Root` surface** (`os/os.go`):
  - Added `ReadDir`, `RemoveAll`, `Rename`, `Chmod` (with `checkPerm`), and `ReadFileLimit`; delegated `Root.MkdirAll` to native Go 1.25 `os.Root.MkdirAll`.
- [x] **Tighten extracted file permissions in `archive/tar` & `archive/zip`** (`archive/tar/tar.go`, `archive/zip/zip.go`):
  - Default extracted files to `& 0o600` with opt-in `Limits.PreserveExecBit` (`& 0o700`).
- [x] **Replace substring DOCTYPE/ENTITY check in `encoding/xml`** (`encoding/xml/xml.go`):
  - Reject `xml.Directive` tokens in the token loop.

---

## 2. Close `gardenlint` Static Analysis Bypasses & Missing Bans

In `cmd/gardenlint/analyzer.go`:

- [x] **Ban missing high-risk stdlib packages:**
  - Added `io/ioutil`, `syscall`, `C` (cgo), `net/rpc`, `net/http/fcgi`, `compress/bzip2`, `compress/lzw`, and `//go:linkname` directive detection; mapped `compress/zlib`, `compress/flate`, `encoding/csv`, `net/mail`, `net/smtp`, and `mime/multipart` in `ReplacedStdlib`.
- [x] **Close `http.ResponseWriter` write-sink bypasses:**
  - Closed variadic `io.Writer` params (`io.MultiWriter(w)`), method values (`fn := w.Write`), `*ast.ReturnStmt`, `*ast.CompositeLit` (slice/array/map/struct), explicit conversions (`io.Writer(w)`), and unnamed/custom writer interfaces.

---

## 3. Missing Stdlib Packages & Hardening Surfaces

- [x] **`compress/zlib` & `compress/flate`** — size-bounded decompression readers + tests + fuzz target.
- [x] **`encoding/csv`** — byte/record-capped reader + formula-injection-neutralizing writer + tests + fuzz target.
- [x] **`net/smtp` & `net/mail`** — CRLF/NUL rejection, size-bounded `ReadMessage`, SSRF-safe TLS-enforcing SMTP client + tests + fuzz target.
- [x] **`mime/multipart`** — part-count & byte-capped reader/ReadForm + tests + fuzz target.
- [x] **`fmt` completeness** (`fmt/fmt.go`) — `Scanf`, `Appendf`, `Append`, `Appendln`.

---

## 4. Migration Tooling (`gardenmigrate`) & `ENDGAME_FANTASY.md` Governance

### 4.1 `cmd/go.mod` & `gardenmigrate`
- [x] **Go version alignment** (`cmd/go.mod`):
  - `cmd/go.mod` intentionally stays on `go 1.26.0` with `golang.org/x/tools v0.54.0` so tooling supports Go 1.26 and Go 1.27+ export data v5 (core library & `reporting/` remain Go 1.25+).
- [x] **Expand `gardenmigrate rewrite` coverage** (`cmd/gardenmigrate/migrate.go`):
  - Expanded `migratableImports` to cover `database/sql`, `os/exec`, `regexp`, `os`, `net/url`, `html`, `html/template`, `text/template`, `fmt`, `flag`, `log/slog`, `encoding/{csv,json,xml}`, `compress/{gzip,zlib,flate}`, `mime/multipart`, `net/mail`, `net/http/pprof`, `path/filepath`, `crypto/rand`.
- [x] **Fix `gardenmigrate burndown` blind spots** (`cmd/gardenmigrate/migrate.go`):
  - Added detection for dot-imported and function-value escape-hatch references.

### 4.2 Implement `ENDGAME_FANTASY.md` (Escape-Hatch Ratchet & LLM Guardrails)
- [x] **Baseline / ratchet & diff-aware mode in `gardenlint`** (`cmd/gardenlint`):
  - Supports `-baseline=.garden-baseline.json`, `-git-diff <git-ref>`, and safe-alternative diagnostic hints.
- [x] **Build `cmd/gardenreview`** (`cmd/gardenreview`):
  - Implemented PR/diff scanner emitting Markdown, GitHub Actions annotations, and SARIF 2.1.0, detecting baseline inflation and enforcing optional `// garden:audit <reason>` comments.
- [x] **Ship LLM & coding-agent guardrails:**
  - Added `templates/AGENTS.md.tmpl`, `templates/CODEOWNERS.tmpl`, `templates/github-workflow.yml.tmpl`, and updated `skills/garden-adopt/SKILL.md` and `skills/garden-burndown/SKILL.md`.

### 4.3 `reporting/` Collector Enhancements
- [x] **Enhance `reporting/collector.go`**:
  - Added COOP/COEP/Permissions-Policy structured fields, Unicode control/bidi scrubbing, `NewIPRateLimiter` hook, and standalone `reporting/cmd/reporting-collector` binary.

---

## 5. Testing, Fuzzing & Repository Infrastructure

- [x] **Add GitHub Actions CI (`.github/workflows/ci.yml`)** across `.`, `cmd/`, and `reporting/`.
- [x] **Add native Go fuzz tests (`Fuzz*`)** for `compress/zlib`, `encoding/csv`, `net/mail`, `mime/multipart`, `net/url`, and `log/slog.SanitizeString`.
- [x] **Add targeted regression tests** for `net/http`, `net/http/httputil`, `net`, `crypto`, `log/slog`, `reporting`, `cmd/gardenlint`, and `cmd/gardenreview`.
- [x] **Repo ergonomics & community docs**: Added `Makefile`, `SECURITY.md`, `CONTRIBUTING.md`, and `CODEOWNERS`.
