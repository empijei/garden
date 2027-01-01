<div align="center">

# garden

**A hardened, zero-dependency replacement for the Go standard library.**

<img src="tools/assets/garden-hero.jpg" alt="Three cute Go gophers happily tending a sunlit flower and vegetable garden behind a sturdy white picket fence" width="100%" />

*The name is a pun on **Go harden** (`g-harden` → `garden`)—and because gophers are much safer behind a garden fence.*

</div>

---

`garden` (`github.com/empijei/garden`, targeting **Go 1.25+**) mirrors the Go standard library directory tree (`github.com/empijei/garden/<stdlib-path>`) while replacing injection-prone and unsafe APIs with compile-time safe-by-construction alternatives inspired by [`safesql`](https://github.com/google/go-safeweb/tree/master/safesql), removing broken primitives and insecure defaults, and shipping a companion static analyzer (`gardenlint`) to keep the fence intact.

> **Status:** All four stdlib tiers, `tools/gardenlint`, `tools/gardenmigrate`, the `tools/reporting/` collector, and `tools/skills/` are implemented and tested — see [ROADMAP.md](ROADMAP.md) for the full package hardening matrix and verification strategy.

---

## Philosophy: Safe by Construction, Not by Vigilance

Most security bugs in Go applications happen at the boundary between **trusted developer intent** (a SQL query, a shell command, an HTML template, a redirect target, a file path) and **untrusted runtime input**. Traditional code review and runtime sanitization try to catch mistakes *after* they are written. `garden` instead uses Go's type system, API surface design, and static analysis to make whole classes of vulnerabilities unrepresentable in the first place.

Every package in `garden` is built on **four load-bearing invariants**:

<p align="center">
  <img src="tools/assets/garden-fence.jpg" alt="A cheerful Go gopher holding a glowing golden seed packet safely inside a padlocked white picket garden fence, while grumpy spiky purple weeds are kept outside" width="85%" />
</p>

### 1. Compile-Time Trust Boundaries (`stringConstant` + Sealed Types)

Security-sensitive sinks—SQL queries, command names, HTML/templates, URLs, resource URLs, scripts, styles, regex patterns, format strings, and static file paths—never accept a raw `string`.

- **Compile-time constants only:** Constructors accept an unexported `type stringConstant string`, which Go's type system only satisfies with **untyped compile-time string constants** (e.g., `sql.New("SELECT id FROM users WHERE email = ?")`). Passing a runtime `string` variable, `fmt.Sprintf(...)`, or dynamic concatenation fails to compile.
- **Domain-distinct, non-interchangeable sealed types:** Trust is not one-size-fits-all. A `TrustedHTML` is not a `TrustedURL`; a `TrustedURL` (safe for `<a href>` or redirects) is not a `TrustedResourceURL` (safe for `<script src>`); and none of them are interchangeable with `TrustedSQL`, `TrustedCommand`, `TrustedPath`, `TrustedTemplate`, or `TrustedRegex`. Each type wraps an unexported field so callers cannot forge values with struct literals or mix trust contexts.
- **Safe combinators for dynamic composition:** When queries, paths, or markup must be built dynamically, each domain provides invariant-preserving combinators (`Concat`, `Join`, parameterization, typed builders, or `os.Root` confinement).

### 2. Auditable Escape Hatches (`legacyconversions` & `uncheckedconversions`)

Real-world migrations occasionally require bridging legacy code or audited runtime configuration. Rather than weakening the main API, `garden` isolates all bypasses in dedicated subpackages wired through `internal/raw`:

- **`legacyconversions`** — temporary migration debt introduced while onboarding an existing codebase.
- **`uncheckedconversions`** — explicitly audited runtime construction where compile-time constants are genuinely impossible.

Because bypasses never live in the main package, every single one is trivially greppable, reviewable via `CODEOWNERS`, and policy-checked by `gardenlint`.

### 3. Surface Reduction & Safe Defaults

Insecure APIs are **omitted entirely**, not merely deprecated:

- **No broken primitives or global mutable state:** Broken crypto (`crypto/md5`, `crypto/sha1`, `crypto/des`, `crypto/rc4`, `crypto/dsa`), unauthenticated cipher modes, global HTTP singletons (`http.DefaultServeMux`, `http.DefaultClient`), implicit `init()` side effects (`net/http/pprof`), and unsafe deserialization (`encoding/gob`) are excluded and banned.
- **Hardened out of the box:** Mandatory HTTP and network timeouts, SSRF-blocking dialers (denying loopback, RFC1918, link-local, and cloud metadata IPs by default), TLS 1.3 by default (TLS 1.2 floor, no `InsecureSkipVerify`), `os.Root`-confined file and archive extraction, size-bounded JSON/XML/gzip decoding, and a `web.dev/security` headers middleware modeled on `http.CrossOriginProtection` (with `Report-Only` rollout support).
- **Drop-in compatibility where it's safe:** Benign stdlib types and constants are re-exported via Go type aliases (`type T = stdlib.T`) and standard interfaces (`http.Handler`, `http.ResponseWriter`) are preserved, so adoption is mostly an import-path rewrite plus fixing genuine trust boundaries.

### 4. Static Enforcement (`gardenlint` — Closing the Bypass Loop)

A hardened library only protects a codebase if callers cannot accidentally import the unhardened stdlib package or route around the type system. `garden` pairs its packages with `tools/gardenlint`, a `go/analysis` linter that:

- Bans direct imports of replaced or unsafe stdlib packages and gates `legacyconversions`, `uncheckedconversions`, `unsafe`, and `reflect`.
- Blocks the Go generics `~string` constructor bypass (passing a `stringConstant`-taking constructor as a function value into a generic helper to smuggle a runtime `string`).
- Enforces safe usage of stdlib-compatible interfaces—for example, banning raw `http.ResponseWriter` writes (`w.Write`, `io.WriteString`, `fmt.Fprint*`, `io.Copy`) in favor of `garden/net/http`'s typed response helpers (`WriteHTML`, `WriteTemplate`, `WriteJSON`, `WriteText`, `ServeSafeFile`).

---

## Tending the Garden: Zero Dependencies & Ratchet Adoption

<p align="center">
  <img src="tools/assets/garden-tending.jpg" alt="Two Go gophers tending a garden: one with spectacles inspecting tidy sprouted pots with a magnifying glass, and another pruning tangled weeds with shears to reveal blooming flowers" width="85%" />
</p>

- **Zero-dependency library core:** The root `github.com/empijei/garden` module wraps the Go 1.25+ standard library directly with **zero external dependencies** (Go 1.25 provides native `os.Root` and `net/http.CrossOriginProtection`). Companion tooling (`tools/gardenlint`, `tools/gardenmigrate`, `tools/gardenreview`) and the optional web security report collector (`tools/reporting/`) live together in a single nested `tools/go.mod` module so library consumers inherit nothing extra.
- **Ratchet migration (`tools/gardenmigrate`):** Adopting a hardened stdlib shouldn't require a flag-day rewrite. `gardenmigrate` mechanically rewrites stdlib imports to `garden/...` and wraps existing incompatible call sites in `legacyconversions` so your codebase compiles on day 1 and you can enable `gardenlint` in CI immediately to stop new unsafe code from entering.
- **Incremental burndown & agent skills (`tools/skills/`):** Dedicated agent skills (`garden-adopt`, `garden-burndown`, and `garden-headers-rollout`) help teams and coding agents steadily prune `legacyconversions` into idiomatic safe-by-construction code and roll out `web.dev/security` headers via `Report-Only` mode + the `tools/reporting/` collector before flipping to enforcement.

---

## Getting Started & Adoption

### 1. Install & Greenfield Usage (Go 1.25+, Zero Dependencies)

```bash
go get github.com/empijei/garden
```

Import `github.com/empijei/garden/<stdlib-path>` instead of the unhardened standard library package:

```go
package main

import (
	"context"

	"github.com/empijei/garden/database/sql"
	"github.com/empijei/garden/html/template"
	"github.com/empijei/garden/net/http"
	"github.com/empijei/garden/net/http/pprof"
	"github.com/empijei/garden/os"
)

var pageTmpl = func() *template.Template {
	t, err := template.New("home").Parse(template.TemplateFromConstant(`<h1>Hello {{.User}}</h1>`))
	if err != nil {
		panic(err)
	}
	return t
}()

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_ = http.WriteTemplate(w, http.StatusOK, pageTmpl, struct{ User string }{User: "Gopher"})
	})
	mux.HandleFunc("/logo.png", func(w http.ResponseWriter, r *http.Request) {
		if err := http.ServeSafeFile(w, r, os.PathFromConstant("assets/logo.png")); err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	})

	// Explicit non-default pprof server (zero init() side effects on DefaultServeMux).
	adminMux := http.NewServeMux()
	pprof.Register(adminMux)
	go func() {
		_ = http.NewServer("127.0.0.1:6060", adminMux).ListenAndServe()
	}()

	// Hardened server with mandatory timeouts, TLS 1.3 default, SecurityHeaders, and CSRF protection.
	srv := http.NewServer(":8443", mux)
	_ = srv.ListenAndServeTLS(
		os.PathFromConstant("cert.pem"),
		os.PathFromConstant("key.pem"),
	)
}

func findUser(ctx context.Context, db *sql.DB, id int64) {
	// Compile-time constant query only; runtime strings fail to compile.
	_ = db.QueryRowContext(ctx, sql.New("SELECT name FROM users WHERE id = ?"), id)
}
```

### 2. Adopting in an Existing Codebase (Ratchet Migration)

Install the tooling from the separate `tools` module (requires Go 1.26+ for `golang.org/x/tools v0.54.0`; the root `garden` library targets Go 1.25+ with zero external dependencies):

```bash
go install github.com/empijei/garden/tools/gardenlint/cmd/gardenlint@latest
go install github.com/empijei/garden/tools/gardenmigrate/cmd/gardenmigrate@latest
go install github.com/empijei/garden/tools/gardenreview/cmd/gardenreview@latest
```

Then run the ratchet onboarding workflow (also packaged as an agent skill in [tools/skills/garden-adopt/SKILL.md](tools/skills/garden-adopt/SKILL.md)):

```bash
# 1. Preview and apply blanket migration (literals -> safe constructors, dynamic strings -> legacyconversions).
gardenmigrate rewrite .
gardenmigrate rewrite -write .

# 2. Verify tests and record your baseline escape-hatch count N.
go test -race ./...
gardenmigrate burndown .

# 3. Enable CI gates so new code cannot regress and debt can only shrink:
gardenlint -allow-legacy ./...
gardenmigrate burndown -max=<N> .
```

Gate `**/legacyconversions/**` and `**/uncheckedconversions/**` in `CODEOWNERS`, then burn down remaining sites incrementally using [tools/skills/garden-burndown/SKILL.md](tools/skills/garden-burndown/SKILL.md) until `legacy_count` reaches `0` and `-allow-legacy` can be removed from CI.

### 3. Rolling Out Security Headers Safely (Report-Only → Enforcement)

`garden/net/http`'s `SecurityHeaders` middleware is modeled on Go's `http.CrossOriginProtection` and enables all `web.dev/security` recommended headers (`CSP`, `COOP`, `COEP`, `CORP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) by default.

Roll them out in Report-Only mode first alongside the [`tools/reporting/`](tools/reporting/) collector package (in the `tools` module; see [tools/skills/garden-headers-rollout/SKILL.md](tools/skills/garden-headers-rollout/SKILL.md)):

```go
sec := http.NewSecurityHeaders()
sec.SetReportOnly(true)
_ = sec.SetReportingEndpoint("default", url.FromConstant("https://reports.example.com/v1/security"))

handler := http.NewCrossOriginProtection().Handler(sec.Handler(mux))
```

Once reports collected by `github.com/empijei/garden/tools/reporting` (`application/reports+json` and `application/csp-report`) show no breakages, flip `sec.SetReportOnly(false)`.

---

## What's in the Garden

`garden` mirrors the standard library across four prioritized tiers:

| Tier | Packages | Threat Classes Addressed |
| :--- | :--- | :--- |
| **1. Injection & Execution Sinks** | `database/sql`, `os/exec`, `net/http` (+ `httputil`, `pprof`), `html/template`, `html`, `text/template` | SQL injection, command/arg/env injection, XSS, SSTI, CSRF, SSRF, open redirects, Slowloris, clickjacking, MIME sniffing, accidental pprof exposure |
| **2. Cryptography, TLS & Randomness** | `crypto/tls`, `crypto/cipher`, `crypto/rsa`, `crypto/x509`, `crypto/rand` | TLS downgrade & MITM, padding oracles, nonce reuse, weak keys & signatures, broken hashes/ciphers, non-crypto randomness |
| **3. Filesystem, Archives & Serialization** | `os`, `path/filepath`, `archive/zip`, `archive/tar`, `compress/gzip`, `encoding/json`, `encoding/xml` | Path traversal, symlink TOCTOU, Zip Slip, zip/decompression bombs, Billion Laughs, memory exhaustion, field smuggling |
| **4. Networking, Parsing, Formatting & Logging** | `net`, `net/url`, `regexp`, `fmt`, `log/slog` | SSRF, hanging connections, `javascript:`/`data:` scheme smuggling, dynamic regex DoS, format string injection, log injection & secret leakage |

Every package is verified with three layers of tests: **compile-fail negative tests** (`internal/compiletest`), **adversarial runtime security tests**, and **`gardenlint` `analysistest` suites**.

See [ROADMAP.md](ROADMAP.md) for the complete package matrix, repository layout, and phased rollout plan.

---

## License

See [LICENSE](LICENSE).
