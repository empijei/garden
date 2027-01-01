# Garden Roadmap

**Goal:** Build `garden`, a hardened replacement for the Go standard library that mirrors the stdlib directory tree (`<module>/<stdlib-path>`), eliminates injection classes at compile time using the [`empijei/safesql`](https://github.com/google/go-safeweb/tree/master/safesql) pattern, and removes unsafe primitives and insecure defaults from the API surface.

---

## 1. Core Principles & Invariants

Every package in `garden` adheres to four load-bearing invariants:

1. **Compile-Time Trust Boundaries (`stringConstant` + Domain-Distinct Sealed Types)**
   - Security-sensitive sinks (SQL queries, command names, HTML/templates, URLs, resource URLs, scripts, styles, regex patterns, format strings, static file paths) do not accept raw `string`.
   - Constructors accept an unexported `type stringConstant string`, which Go's type system only satisfies with **untyped compile-time string constants** (e.g., `New("SELECT ...")`). Passing a runtime `string` variable fails to compile.
   - **Distinct, non-interchangeable sealed types per trust domain:** a `TrustedHTML` is not a `TrustedURL`, a `TrustedURL` (safe for `<a href>` / redirects) is not a `TrustedResourceURL` (safe for `<script src>`), and none of them are interchangeable with `TrustedSQL`, `TrustedCommand`, `TrustedPath`, `TrustedTemplate`, or `TrustedRegex`. Each type wraps an unexported field with no implicit conversions between domains, so callers cannot forge them via struct literals or mix trust contexts.
   - Dynamic composition is only possible through domain-specific safe combinators (e.g., `Concat`, `Join`, parameterization, or typed builders) that preserve that domain's invariant.

2. **Auditable Escape Hatches (`legacyconversions` / `uncheckedconversions`)**
   - Real-world migrations occasionally require bridging runtime strings from trusted configuration or legacy code.
   - All bypasses live in dedicated subpackages (`legacyconversions` for incremental migration, `uncheckedconversions` for audited runtime construction) wired via `internal/raw`, never in the main package. This makes every bypass trivially greppable and gateable via `CODEOWNERS` and static analysis.

3. **Surface Reduction & Safe Defaults**
   - Broken cryptographic primitives, insecure modes, global mutable singletons (`http.DefaultServeMux`, `http.DefaultClient`), and unsafe legacy APIs are **omitted entirely**, not merely deprecated.
   - Safe stdlib types and constants are re-exported via Go type aliases (`type T = stdlib.T`) where possible so adoption is primarily an import-path rewrite plus fixing compile errors at genuine trust boundaries.

4. **Static Enforcement (Closing the Bypass Loop)**
   - A hardened library only works if callers cannot accidentally import the unhardened stdlib package, bypass safe helpers on stdlib interfaces, or forge sealed types with `unsafe`/`reflect`.
   - `garden` will ship a companion `go/analysis` linter (`tools/gardenlint`, isolated in its own `go.mod` so the core `github.com/empijei/garden` module remains strictly **zero-dependency**) that:
     - Bans direct imports of replaced/unsafe stdlib packages and restricts `uncheckedconversions`, `legacyconversions`, `unsafe`, and `reflect`.
     - Prevents the Go generics `~string` constructor-bypass (passing a `stringConstant`-taking constructor such as `sql.New` as a function value into a generic `func[T ~string](ctor func(T) ..., s string)` so type inference instantiates `T` with the unexported `stringConstant` and converts a runtime `string` via `T(s)`), by flagging non-direct-call uses of safe constructors / generic instantiation over unexported `stringConstant` types.
     - Enforces safe usage of stdlib interfaces that must remain compatible for adoption—in particular, banning raw writes to `http.ResponseWriter` (`w.Write`, `io.WriteString`, `fmt.Fprint*`, `io.Copy`) in favor of `garden/net/http`'s safe response helpers.

---

## 2. Repository Layout

```text
garden/
├── go.mod                   # Zero-dependency core module (github.com/empijei/garden)
├── ROADMAP.md
├── tools/
│   ├── go.mod               # Separate tooling module (golang.org/x/tools)
│   ├── gardenlint/          # go/analysis CLI banning unhardened stdlib imports & bypasses
│   ├── gardenmigrate/       # Automated codemod: blanket legacyconversions + burndown inventory
│   ├── gardenreview/        # PR/diff analyzer & reviewer bot
│   ├── reporting/
│   │   ├── go.mod           # Separate module: web security report collector endpoint
│   │   └── ...              # Reporting API (application/reports+json) & legacy CSP report collector
│   ├── skills/              # Agent skills (SKILL.md) for adoption & gradual legacyconversions burndown
│   │   ├── garden-adopt/    # Blanket migration + gardenlint ratchet setup
│   │   ├── garden-burndown/ # Incremental upgrade from legacyconversions to safe idioms
│   │   └── garden-headers-rollout/ # Report-Only rollout, report triage, and switch to enforcement
│   ├── templates/           # Drop-in CODEOWNERS, AGENTS.md, and GitHub Actions templates
│   └── assets/              # README illustrations
├── internal/
│   ├── raw/                 # Internal bridge for legacyconversions / uncheckedconversions
│   └── compiletest/         # Negative-compilation test harness (verifies runtime strings fail to compile)
├── database/
│   └── sql/                 # Hardened database/sql (safesql model)
├── os/
│   ├── ...                  # Hardened os (os.Root confinement, safe defaults)
│   └── exec/                # Hardened os/exec (no shell/command injection)
├── net/
│   ├── ...                  # Hardened net (SSRF-aware dialer, mandatory timeouts)
│   ├── http/                # Hardened net/http (timeouts, XSS/CSRF/SSRF/open-redirect defenses)
│   │   ├── httputil/        # Hardened ReverseProxy
│   │   └── pprof/           # Explicit non-default pprof handler (zero init() side effects)
│   └── url/                 # Scheme-allowlisted URL parsing & TrustedURL
├── html/
│   ├── ...                  # Escaping helpers
│   └── template/            # Sealed TrustedHTML/JS/CSS/URL + TrustedTemplate
├── text/
│   └── template/            # TrustedTemplate to prevent SSTI
├── crypto/
│   ├── cipher/              # AEAD-only encryption
│   ├── rand/                # Default CSPRNG
│   ├── rsa/                 # OAEP/PSS only, minimum key size enforced
│   ├── tls/                 # TLS 1.3 default (min 1.2), no InsecureSkipVerify
│   └── x509/                # Safe verification defaults, no MD5/SHA1 signatures
├── archive/
│   ├── tar/                 # Bounded reads, os.Root-confined extraction (no Zip Slip)
│   └── zip/                 # Bounded reads, os.Root-confined extraction (no Zip Slip / zip bombs)
├── compress/
│   └── gzip/                # Size-bounded decompression (+ zlib/flate as needed)
├── encoding/
│   ├── json/                # Size-bounded decoding, strict defaults
│   └── xml/                 # Entity-expansion limits, size-bounded decoding
├── path/
│   └── filepath/            # Root-confined path helpers
├── regexp/                  # TrustedRegex for Compile/MustCompile
├── fmt/                     # stringConstant format strings
└── log/
    └── slog/                # Control-char sanitization, secret redaction
```

---

## 3. Package Hardening Matrix

### Tier 1 — Injection & Execution Sinks (Highest Priority)

| Stdlib Package | Primary Threat Classes | Key Hardening Changes | Removed / Banned Symbols |
| :--- | :--- | :--- | :--- |
| **`database/sql`** | SQL injection | Require `TrustedSQL` (built from `stringConstant`) for `Query*`, `Exec*`, `Prepare*`; safe combinators (`Concat`, `Join`); enforce parameterized args; re-export safe types (`Rows`, `Row`, `Result`, `Null*`). | Raw `string` query parameters. |
| **`os/exec`** | Command injection, `PATH` hijacking, arg smuggling, env injection | Require `TrustedCommand` (`stringConstant` or validated absolute path) for binary; require `context.Context`; explicit safe `Env` allowlisting instead of inheriting `os.Environ()`; sensible `WaitDelay`. | `Command` (context-free), dynamic binary lookup via raw `string`, implicit shell wrappers. |
| **`net/http`** | XSS, CSRF, SSRF, Open Redirect, Slowloris, path traversal, XS-Leaks, clickjacking, MIME sniffing, global state | **Interfaces:** preserve `http.Handler` / `http.ResponseWriter` for drop-in adoption; pair with safe typed response helpers (`WriteHTML(w, TrustedHTML)`, `WriteJSON(w, v)`, `WriteText(w, s)`, etc.) that set `Content-Type` + `X-Content-Type-Options: nosniff`, enforced by `gardenlint` banning raw `ResponseWriter` writes.<br>**Security Headers Middleware:** a simple `http.CrossOriginProtection`-style API (e.g., `NewSecurityHeaders()` / `.Handler(h)` with explicit per-pattern bypass/customization and **Report-Only mode** via `Content-Security-Policy-Report-Only`, `COOP-Report-Only`, `COEP-Report-Only`, and `Reporting-Endpoints`) that enables all `web.dev/security` recommended headers by default (`Content-Security-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, `Cross-Origin-Resource-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`), composing cleanly with `CrossOriginProtection` (Fetch Metadata CSRF defense).<br>**Server:** mandatory timeouts (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, `MaxHeaderBytes`); `Redirect` requires `TrustedURL` or same-origin check.<br>**Client:** mandatory timeouts + `context.Context`; SSRF-blocking `DialContext` (blocks loopback/RFC1918/link-local/cloud metadata by default); strict redirect validation.<br>**Files:** `os.Root` / `io/fs.FS` only. | `DefaultServeMux`, `DefaultClient`, package-level `Handle`/`HandleFunc`/`Get`/`Post`/`Head`/`ListenAndServe`, raw-path `ServeFile`, `http.Dir`; direct `w.Write` / `fmt.Fprint*` / `io.WriteString` on `ResponseWriter` (banned via `gardenlint`). |
| **`net/http/httputil`** | Header smuggling, SSRF, hop-by-hop abuse | Expose only `Rewrite`-based `ReverseProxy` backed by the hardened `http.Client` / transport. | `ReverseProxy.Director`, `NewSingleHostReverseProxy` (if unsafe). |
| **`net/http/pprof`** | Accidental public exposure of profiling/heap/goroutine endpoints via `init()` on `DefaultServeMux` | Provide an explicit `Handler()` / `Register(mux)` so pprof can be safely mounted in prod on a dedicated non-default handler (e.g., localhost/internal admin server or behind auth middleware). Built directly on `runtime/pprof` and `runtime/trace` so importing it has **zero `init()` side effects** on `http.DefaultServeMux`. | Implicit `init()` registration on `http.DefaultServeMux` (stdlib `net/http/pprof` banned by `gardenlint`). |
| **`html/template`** & **`html`** | XSS, Server-Side Template Injection (SSTI) | Replace raw-string escape types (`template.HTML`, `JS`, `CSS`, `URL`, `HTMLAttr`, `Srcset`) with sealed `TrustedHTML`, `TrustedScript`, `TrustedStyle`, `TrustedURL`, `TrustedResourceURL`; require `TrustedTemplate` (`stringConstant` or `embed.FS`) for `Parse*`. | `template.HTML`, `template.JS`, `template.CSS`, `template.URL`, `template.HTMLAttr`, `template.Srcset`, raw-string `Parse`. |
| **`text/template`** | Template injection, secret exfiltration | Require `TrustedTemplate` (`stringConstant` or `embed.FS`) for `Parse*`; clearly document non-HTML scope. | Raw-string `Parse`. |

### Tier 2 — Cryptography, TLS & Randomness

| Stdlib Package | Primary Threat Classes | Key Hardening Changes | Removed / Banned Symbols |
| :--- | :--- | :--- | :--- |
| **`crypto/tls`** | Downgrade attacks, MITM, weak ciphers | Default `MinVersion` to TLS 1.3 (floor TLS 1.2); safe cipher suites only; strict certificate verification. | `InsecureSkipVerify`, `VersionTLS10`, `VersionTLS11`, `VersionSSL30`, weak `TLS_*` cipher constants. |
| **`crypto/cipher`** | Padding oracles, malleability, nonce reuse | Expose AEAD constructions (`NewGCM`, `NewGCMWithRandomNonce`); provide high-level seal/open helpers that manage nonces safely. | Unauthenticated modes (`NewCBCEncrypter`/`Decrypter`, `NewCFBEncrypter`/`Decrypter`, `NewOFB`, `NewCTR`). |
| **`crypto/rsa`** | Bleichenbacher oracle, weak keys | Enforce minimum key size (≥ 2048-bit, recommend 3072+); OAEP for encryption, PSS for signatures. | `EncryptPKCS1v15`, `DecryptPKCS1v15`, `SignPKCS1v15` (or isolate legacy verification). |
| **`crypto/x509`** | Weak signatures, misconfigured trust | Safe verification defaults; strong signature algorithms only. | `MD5WithRSA`, `SHA1WithRSA`, `DSAWithSHA1`, `ECDSAWithSHA1`, `DecryptPEMBlock` (legacy RFC 1423). |
| **`crypto/rand`** | Predictable keys/tokens | Re-export `crypto/rand` (`Read`, `Text`, `Int`) as the primary randomness API. | — |
| **Omitted Crypto Packages** | Broken primitives | **Not provided in `garden` and banned by `gardenlint`:** `crypto/md5`, `crypto/sha1`, `crypto/des`, `crypto/rc4`, `crypto/dsa`. | Entire packages banned (use `crypto/sha256`/`sha512`/`sha3`, `crypto/aes`, `crypto/ed25519`, `crypto/ecdsa`). |
| **`math/rand` & `math/rand/v2`** | Weak randomness in security contexts | Banned by default in `gardenlint` or restricted to explicit non-crypto opt-in. | Global `math/rand` helpers. |

### Tier 3 — Filesystem, Archives & Serialization

| Stdlib Package | Primary Threat Classes | Key Hardening Changes | Removed / Banned Symbols |
| :--- | :--- | :--- | :--- |
| **`os`** | Path traversal, symlink TOCTOU, permissive file modes | Require `os.Root` for dynamic/untrusted relative paths; require `TrustedPath` (`stringConstant`) for top-level `Open`/`ReadFile`/`WriteFile`; restrictive default permissions (`0600`/`0700`); safe `CreateTemp`/`MkdirTemp`. | Raw-string `Open`, `Create`, `ReadFile`, `WriteFile`, `Remove`, `RemoveAll`, `Chmod` with world-writable defaults. |
| **`path/filepath`** | Path traversal via `Join` | Provide root-confined resolution helpers and `Localize`; forbid using `Join` as a security boundary. | `EvalSymlinks` misuse patterns (prefer `os.Root`). |
| **`archive/zip` & `archive/tar`** | Zip Slip, Zip Bombs, symlink escape | Built-in max decompressed byte limit, max entry count, and max path depth; safe extraction API writing strictly through `os.Root` and rejecting absolute paths, `..`, and escaping symlinks. | Unbounded reader / raw-path extraction helpers. |
| **`compress/gzip`** (+ `zlib`, `flate`) | Decompression bombs (memory/CPU exhaustion) | Mandatory decompression byte limit on `NewReader` (configurable cap, never unbounded by default). | Unbounded `NewReader`. |
| **`encoding/json`** | Memory exhaustion, field smuggling | Size-bounded decoding by default; strict mode (`DisallowUnknownFields`) as default with explicit opt-out. | Unbounded `NewDecoder` without limit wrapper. |
| **`encoding/xml`** | Entity expansion (Billion Laughs), memory exhaustion | Size-bounded decoding, strict entity expansion limits, safe `Entity` map defaults. | Unbounded `NewDecoder`. |
| **Omitted Packages** | Untrusted deserialization, RCE, type-safety bypass | **Banned by `gardenlint`:** `encoding/gob` (untrusted DoS), `net/http/cgi` (env/RCE), `plugin`, `unsafe`. | Entire packages banned in application code. |

### Tier 4 — Networking, Parsing, Formatting & Logging

| Stdlib Package | Primary Threat Classes | Key Hardening Changes | Removed / Banned Symbols |
| :--- | :--- | :--- | :--- |
| **`net`** | SSRF, hanging connections | `Dialer` with mandatory timeouts and configurable IP/CIDR blocklist (denying loopback, RFC1918, link-local, and cloud metadata IPs by default for external traffic). | Timeout-free `Dial`. |
| **`net/url`** | Scheme smuggling (`javascript:`, `data:`), open redirect | Scheme-allowlisted parser (`ParseHTTPS`, `ParseHTTPOrHTTPS`) returning `TrustedURL`. | Unvalidated `Parse` passed to redirects/HTML. |
| **`regexp`** | Dynamic regex compile DoS | `Compile` / `MustCompile` require `TrustedRegex` (`stringConstant`). | Raw-string `Compile` (moved to `uncheckedconversions` with length cap). |
| **`fmt`** | Format string injection | `Printf`, `Sprintf`, `Fprintf`, `Errorf` take `stringConstant` for the format parameter. | Raw-string format parameter. |
| **`log/slog`** | Log injection (CRLF/ANSI), secret leakage | Default handler sanitizes control characters/newlines; `Secret[T]` / redacting `LogValuer` wrapper; omit unstructured `log`. | Unstructured `log.Print*` / `log.Fatal*`. |

---

## 4. Phased Execution Plan (Dependency-Ordered)

Work is ordered by causal dependencies so independent packages can be developed in parallel once Phase 0 establishes the shared conventions.

### Phase 0 — Foundation & Verification Harness (Critical Path)
1. **Initialize Go module** (`go.mod` for `github.com/empijei/garden`, Go 1.25+ floor, strictly zero external dependencies).
2. **Define shared conventions** in `internal/raw` and `README.md`:
   - `stringConstant` pattern and sealed struct layout.
   - Dual escape-hatch layout: `legacyconversions` (migration debt) and `uncheckedconversions` (audited runtime construction), plus doc warnings.
   - Type-alias re-export conventions for stdlib compatibility.
3. **Build `internal/compiletest`**: a fast test helper (using `go/types` or `go test` on `txtar` snippets) that asserts **negative compilation**—proving that passing a dynamic `string` to any `garden` sink fails to type-check.
4. **Scaffold `tools/gardenlint`** (in its own `go.mod` to keep the root library zero-dependency):
   - Import-banning analyzer mapping banned stdlib packages → `garden` replacements, plus allowlist support for `legacyconversions`/`uncheckedconversions`.
   - `stringConstant` generic-bypass analyzer: detects passing any `garden` safe constructor (functions taking an unexported `stringConstant` parameter) as a function value—especially into `~string`-constrained generics where type inference allows `T(runtimeStr)` to forge a `stringConstant`—requiring safe constructors to be called directly with untyped constants.
   - `ResponseWriter` write-sink analyzer: flags direct calls to `w.Write(...)`, `io.WriteString(w, ...)`, `fmt.Fprint*(w, ...)`, and `io.Copy(w, ...)` where the target implements `http.ResponseWriter`, requiring callers to use `garden/net/http`'s approved safe write helpers instead.

*Exit criteria:* `go test ./...` passes, `internal/compiletest` catches a deliberately broken sink, and `gardenlint` passes `analysistest` on banned imports, `~string` generic constructor bypasses, and raw `ResponseWriter` writes.

### Phase 1 — High-Impact Injection Sinks (Parallelizable Islands)
Once Phase 0 is merged, these four packages have minimal coupling and can proceed concurrently:
- **`database/sql`**: Reference implementation of the `safesql` pattern in `garden`.
- **`os/exec`**: `TrustedCommand`, `CommandContext`-only API, safe env/arg handling.
- **`html/template`, `html`, `text/template`**: Sealed `TrustedHTML`/`TrustedURL`/`TrustedScript`/`TrustedStyle` + `TrustedTemplate`.
- **`net/http`, `net/http/httputil`, & `net/http/pprof`**: Depends on `html/template` (for `TrustedHTML` responses) and `net/url` (for `TrustedURL` redirects), so start server/client timeout, SSRF core, the `web.dev/security` headers middleware (modeled on `http.CrossOriginProtection`), and side-effect-free `net/http/pprof` in parallel, and wire typed HTML/URL responses once those types land.

### Phase 2 — Cryptography, TLS & Randomness (Parallelizable)
- Implement `crypto/tls`, `crypto/cipher`, `crypto/rsa`, `crypto/x509`, `crypto/rand`.
- Register banned crypto packages (`crypto/md5`, `crypto/sha1`, `crypto/des`, `crypto/rc4`, `crypto/dsa`, `math/rand`) in `gardenlint`.

### Phase 3 — Filesystem, Archives & Serialization (Parallelizable)
- Implement `os` (wrapping `os.Root` + `TrustedPath`) and `path/filepath`.
- Implement `archive/zip`, `archive/tar`, and `compress/gzip` (consuming `garden/os` for `os.Root`-confined extraction).
- Implement `encoding/json` and `encoding/xml`; ban `encoding/gob` in `gardenlint`.

### Phase 4 — Networking, Regex, Formatting & Logging (Parallelizable)
- Implement `net` (SSRF dialer, also consumable by `net/http`), `net/url`, `regexp`, `fmt`, and `log/slog`.
- Finalize `gardenlint` full stdlib banlist.

### Phase 5 — Report Collector, Migration Tooling & Agent Skills
*(Can begin as soon as Phase 1 packages land and grow incrementally with each tier.)*
- **`tools/reporting/` (separate Go module):**
  - Hardened HTTP collector endpoint ingesting both **Reporting API v1** (`application/reports+json` via `Reporting-Endpoints`, covering `csp-violation`, `coop`, `coep`, `permissions-policy-violation`, etc.) and **legacy CSP reports** (`application/csp-report`).
  - Built-in request size caps, strict `Content-Type` checks, structured `log/slog` output, and a pluggable sink interface (logs, metrics, storage) to validate potential breakages during `*-Report-Only` rollouts before flipping to enforcement.
- **`tools/gardenmigrate` (ratchet migration CLI):**
  - **Blanket adoption pass:** Rewrites stdlib imports to `garden/...` and automatically wraps non-constant / incompatible call sites in `legacyconversions` so existing codebases compile immediately and can enable `gardenlint` in CI on day 1 to stop new unsafe code.
  - **Burndown reporting:** Enumerates remaining `legacyconversions` usages by package/type to track migration progress.
- **`tools/skills/` (agent skills):**
  - `garden-adopt`: Runs `gardenmigrate` for blanket onboarding, wires `gardenlint` into CI, and configures `CODEOWNERS` / allowlists for `legacyconversions`.
  - `garden-burndown`: Systematically upgrades `legacyconversions` call sites slice-by-slice to proper safe-by-construction `garden` APIs (parameterized `TrustedSQL`, `os.Root`, `TrustedHTML`, `WriteHTML`/`WriteJSON`, etc.), verifying tests and `gardenlint` at each step.
  - `garden-headers-rollout`: Guides enabling `web.dev/security` headers in Report-Only mode, wiring the `tools/reporting/` collector, triaging violations, and graduating to enforcement mode.

---

## 5. Verification Strategy

Every package must ship with three categories of tests before it is considered complete:

1. **Compile-Fail (Negative) Tests (`internal/compiletest`)**
   - Prove that passing a runtime `string` variable, `fmt.Sprintf(...)`, or string concatenation with a variable into any hardened sink **fails to compile**.
   - Prove that sealed trusted types cannot be constructed via struct literals or direct type conversion from outside the package.
   - Prove **cross-domain type isolation**: passing a trusted type from one domain into another domain's sink (e.g., `TrustedHTML` into a `TrustedURL` redirect or `TrustedURL` into a `TrustedResourceURL` script source) **fails to compile**.
2. **Adversarial Runtime Security Tests**
   - Concrete attack payloads per threat class: SQLi payloads, command/arg injection (`; id`, `--flag`), XSS (`<script>`, `javascript:` URLs), path traversal (`../../etc/passwd`) and symlink escape, Zip Slip archives, decompression bombs, SSRF to `127.0.0.1` / `169.254.169.254` / `[::1]`, TLS 1.0/1.1 downgrade attempts, and oversized JSON/XML payloads.
   - Run with `go test -race ./...`.
3. **Linter Enforcement Tests (`analysistest`)**
   - Verify `gardenlint` flags every replaced or banned stdlib package and reports the corresponding `garden` import path.
   - Verify the `stringConstant` generic-bypass analyzer catches passing safe constructors to `~string` generic helpers (e.g., `bypass[T ~string](sql.New, userInput)`) or storing/aliasing them as function values.
   - Verify the `ResponseWriter` analyzer catches raw `w.Write`, `io.WriteString`, `fmt.Fprint*`, `io.Copy`, and aliased/embedded `ResponseWriter` writes while allowing `garden/net/http`'s approved safe write helpers.

---

## 6. Settled Design Decisions

1. **Module Path & Go Version Floor:** `github.com/empijei/garden`, targeting **Go 1.25+** (leveraging native `os.Root` and `http.CrossOriginProtection`).
2. **Zero External Dependencies:** All runtime packages in the root `github.com/empijei/garden` module wrap the Go standard library directly with **zero third-party dependencies**. Tooling that needs `golang.org/x/tools/go/analysis` (`tools/gardenlint`) lives in a separate nested `go.mod` so library consumers inherit no external dependencies.
3. **`net/http` Interfaces + Static Analysis for `ResponseWriter`:** Keep standard `http.Handler` and `http.ResponseWriter` interfaces so adoption remains ergonomic across the Go ecosystem. Enforce safe response writing (preventing XSS / missing `Content-Type` / MIME sniffing) by providing typed helpers (`WriteHTML`, `WriteJSON`, `WriteText`, etc.) and banning raw `ResponseWriter` writes via a dedicated `gardenlint` pass.
4. **Dual Escape Hatches:** Keep both `legacyconversions` (for incremental migration debt) and `uncheckedconversions` (for audited runtime construction), isolated behind `internal/raw`.
5. **`web.dev/security` Headers Middleware & Report-Only Rollout:** Provide a simple `garden/net/http` middleware modeled on Go's `http.CrossOriginProtection` (`New...` + `.Handler(h)` with explicit opt-out/bypass hooks and Report-Only mode) that enables all `web.dev/security` recommended headers (`CSP`, `COOP`, `COEP`, `CORP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) by default. Pair it with a standalone `tools/reporting/` module providing a hardened collector endpoint (`application/reports+json` and `application/csp-report`) to validate breakages before enforcement.
6. **Ratchet Migration via Codemod + Agent Skills:** Ship `tools/gardenmigrate` to mechanically swap imports and blanket-wrap existing call sites in `legacyconversions` (enabling `gardenlint` immediately to prevent regressions), paired with `tools/skills/` (`garden-adopt`, `garden-burndown`, `garden-headers-rollout`) so coding agents can systematically upgrade `legacyconversions` to idiomatic safe `garden` usage over time.
