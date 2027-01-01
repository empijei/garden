<div align="center">

# garden

**A hardened, zero-dependency replacement for the Go standard library.**

<img src="tools/assets/garden-hero.jpg" alt="Go gophers tending a garden behind a white picket fence" width="100%" />

*Go harden (`g-harden` -> `garden`).*

</div>

---

`garden` (`github.com/empijei/garden`, Go 1.25+) mirrors the Go standard library layout (`github.com/empijei/garden/<stdlib-path>`). It replaces injection-prone APIs with compile-time safe types (inspired by [`safesql`](https://github.com/google/go-safeweb/tree/master/safesql)), drops broken crypto and insecure defaults, and includes a static analyzer (`gardenlint`) to enforce usage.

See [ROADMAP.md](ROADMAP.md) for the full package matrix and implementation status.

## How it works

<p align="center">
  <img src="tools/assets/garden-fence.jpg" alt="Go gopher holding a seed packet inside a padlocked garden fence" width="85%" />
</p>

- **Compile-time trust boundaries:** Sensitive sinks (SQL queries, commands, HTML/templates, URLs, resource URLs, regexes, format strings, static file paths) take an unexported `stringConstant` type instead of `string`. Passing a runtime string variable or concatenation fails to compile. Each domain has its own sealed type (`TrustedSQL`, `TrustedHTML`, `TrustedURL`, `TrustedResourceURL`, `TrustedCommand`, `TrustedPath`, `TrustedTemplate`, `TrustedRegex`) so values cannot be mixed or forged. Dynamic composition uses domain combinators (`Concat`, `Join`, parameterization, `os.Root`).
- **Isolated escape hatches:** Bypasses live in dedicated `legacyconversions` (migration debt) and `uncheckedconversions` (audited runtime boundaries) subpackages wired through `internal/raw`. They stay out of the main packages so they are easy to grep, gate in `CODEOWNERS`, and check with `gardenlint`.
- **Safer defaults, smaller surface:** Broken crypto (`md5`, `sha1`, `des`, `rc4`, `dsa`), unauthenticated cipher modes, `http.DefaultServeMux`, `http.DefaultClient`, `pprof`'s `init()` side effects, and `encoding/gob` are removed. Servers and dialers get timeouts, SSRF IP blocking, TLS 1.3 by default (TLS 1.2 floor, no `InsecureSkipVerify`), `os.Root` confinement, bounded JSON/XML/gzip decoders, and `SecurityHeaders` middleware. Safe stdlib types and interfaces (`http.Handler`, `http.ResponseWriter`) are preserved via aliases.
- **Static enforcement (`gardenlint`):** Bans direct imports of replaced/unsafe stdlib packages, blocks the Go generics `~string` bypass, and disallows raw `http.ResponseWriter` writes (`w.Write`, `io.WriteString`, `fmt.Fprint*`, `io.Copy`) in favor of typed helpers (`WriteHTML`, `WriteTemplate`, `WriteJSON`, `WriteText`, `ServeSafeFile`).

## Install & Usage

The core module targets Go 1.25+ and has zero external dependencies.

```bash
go get github.com/empijei/garden
```

Import `github.com/empijei/garden/<stdlib-path>` in place of the standard library package:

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

	// Explicit pprof server (no init() side effects on DefaultServeMux).
	adminMux := http.NewServeMux()
	pprof.Register(adminMux)
	go func() {
		_ = http.NewServer("127.0.0.1:6060", adminMux).ListenAndServe()
	}()

	// Hardened server: timeouts, TLS 1.3 default, SecurityHeaders, CSRF protection.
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

## Adopting in an Existing Codebase

<p align="center">
  <img src="tools/assets/garden-tending.jpg" alt="Two Go gophers inspecting pots and pruning weeds in a garden" width="85%" />
</p>

Tooling lives in the nested `tools/` module (Go 1.26+) so the core library stays dependency-free:

```bash
go install github.com/empijei/garden/tools/gardenlint/cmd/gardenlint@latest
go install github.com/empijei/garden/tools/gardenmigrate/cmd/gardenmigrate@latest
go install github.com/empijei/garden/tools/gardenreview/cmd/gardenreview@latest
```

Migrate incrementally without rewriting everything up front (also available as an agent skill in [tools/skills/garden-adopt/SKILL.md](tools/skills/garden-adopt/SKILL.md)):

```bash
# 1. Preview and apply rewrite (literals -> safe constructors, dynamic strings -> legacyconversions).
gardenmigrate rewrite .
gardenmigrate rewrite -write .

# 2. Run tests and record your baseline escape-hatch count N.
go test -race ./...
gardenmigrate burndown .

# 3. Gate CI so new unsafe code is blocked and legacy count can only go down:
gardenlint -allow-legacy ./...
gardenmigrate burndown -max=<N> .
```

Add `**/legacyconversions/**` and `**/uncheckedconversions/**` to `CODEOWNERS`, then replace remaining sites over time (see [tools/skills/garden-burndown/SKILL.md](tools/skills/garden-burndown/SKILL.md)) until `legacy_count` hits `0` and `-allow-legacy` can be removed.

## Security Headers Rollout

`garden/net/http`'s `SecurityHeaders` middleware enables `CSP`, `COOP`, `COEP`, `CORP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy` by default.

Start in Report-Only mode with the [`tools/reporting/`](tools/reporting/) collector (see [tools/skills/garden-headers-rollout/SKILL.md](tools/skills/garden-headers-rollout/SKILL.md)):

```go
sec := http.NewSecurityHeaders()
sec.SetReportOnly(true)
_ = sec.SetReportingEndpoint("default", url.FromConstant("https://reports.example.com/v1/security"))

handler := http.NewCrossOriginProtection().Handler(sec.Handler(mux))
```

Once reports (`application/reports+json` and `application/csp-report`) show no breakages, switch to `sec.SetReportOnly(false)`.

## Packages

| Tier | Packages | Threats Addressed |
| :--- | :--- | :--- |
| **1. Injection & Execution** | `database/sql`, `os/exec`, `net/http` (+ `httputil`, `pprof`), `html/template`, `html`, `text/template` | SQLi, command/env injection, XSS, SSTI, CSRF, SSRF, open redirects, Slowloris, clickjacking, MIME sniffing, exposed pprof |
| **2. Crypto, TLS & Random** | `crypto/tls`, `crypto/cipher`, `crypto/rsa`, `crypto/x509`, `crypto/rand` | TLS downgrade/MITM, padding oracles, nonce reuse, weak keys/signatures, broken hashes/ciphers, non-crypto RNG |
| **3. Files, Archives & Encoding** | `os`, `path/filepath`, `archive/zip`, `archive/tar`, `compress/gzip`, `compress/flate`, `compress/zlib`, `encoding/json`, `encoding/xml`, `encoding/csv`, `mime/multipart` | Path traversal, symlink TOCTOU, Zip Slip, decompression bombs, Billion Laughs, memory exhaustion, CSV formulas |
| **4. Net, Parsing & Logging** | `net`, `net/url`, `net/mail`, `net/smtp`, `regexp`, `fmt`, `flag`, `log/slog` | SSRF, hanging connections, `javascript:`/`data:` URLs, regex DoS, format strings, log injection, secret leaks |

Every package is tested with compile-fail tests (`internal/compiletest`), runtime security tests, and `gardenlint` analyzer tests.

## License

See [LICENSE](LICENSE).
