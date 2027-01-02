<div align="center">

# garden

**A hardened, zero-dependency replacement for the Go standard library.**

<img src="tools/assets/garden-hero.jpg" alt="Go gophers tending a garden behind a white picket fence" width="100%" />

*Go harden (`g-harden` -> `garden`).*

</div>

---

`garden` (`github.com/empijei/garden`, Go 1.25+) mirrors the Go standard library (`github.com/empijei/garden/<stdlib-path>`). It replaces unsafe string sinks with compile-time safe types (inspired by [`safesql`](https://github.com/google/go-safeweb/tree/master/safesql)), drops broken crypto and unsafe defaults, and ships a linter (`gardenlint`) to enforce usage.

## How it works

<p align="center">
  <img src="tools/assets/garden-fence.jpg" alt="Go gopher holding a seed packet inside a padlocked garden fence" width="85%" />
</p>

- **Compile-time constants:** Sensitive sinks (SQL, commands, HTML/templates, URLs, regexes, format strings, static file paths) require an unexported `stringConstant` instead of `string`. Runtime strings fail to compile. Each domain has its own sealed type (`TrustedSQL`, `TrustedHTML`, `TrustedURL`, `TrustedResourceURL`, `TrustedCommand`, `TrustedPath`, `TrustedTemplate`, `TrustedRegex`).
- **Separate escape hatches:** Bypasses live in `legacyconversions` (migration debt) and `uncheckedconversions` (audited runtime strings) subpackages, so they are easy to grep and gate in `CODEOWNERS` and `gardenlint`.
- **Safer defaults:** Removes broken crypto (`md5`, `sha1`, `des`, `rc4`, `dsa`), unauthenticated ciphers, `http.DefaultServeMux`, `http.DefaultClient`, `pprof` `init()` hooks, and `encoding/gob`. Adds timeouts, SSRF IP blocking, TLS 1.3 default, `os.Root` confinement, size-bounded decoders, and `SecurityHeaders`.
- **Static checks (`gardenlint`):** Bans direct imports of replaced/unsafe stdlib packages, blocks the Go generics `~string` bypass, and disallows raw `http.ResponseWriter` writes in favor of typed helpers (`WriteHTML`, `WriteTemplate`, `WriteJSON`, `WriteText`, `ServeSafeFile`).

## Install & Usage

Requires Go 1.25+. Zero external dependencies.

```bash
go get github.com/empijei/garden
```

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

	// Explicit pprof server (no init() side effects).
	adminMux := http.NewServeMux()
	pprof.Register(adminMux)
	go func() {
		_ = http.NewServer("127.0.0.1:6060", adminMux).ListenAndServe()
	}()

	// Timeouts, TLS 1.3 default, SecurityHeaders, and CSRF protection enabled.
	srv := http.NewServer(":8443", mux)
	_ = srv.ListenAndServeTLS(
		os.PathFromConstant("cert.pem"),
		os.PathFromConstant("key.pem"),
	)
}

func findUser(ctx context.Context, db *sql.DB, id int64) {
	_ = db.QueryRowContext(ctx, sql.New("SELECT name FROM users WHERE id = ?"), id)
}
```

## Adopting in an Existing Repo

<p align="center">
  <img src="tools/assets/garden-tending.jpg" alt="Two Go gophers inspecting pots and pruning weeds in a garden" width="85%" />
</p>

Install the CLIs from `tools/` (Go 1.26+):

```bash
go install github.com/empijei/garden/tools/gardenlint/cmd/gardenlint@latest
go install github.com/empijei/garden/tools/gardenmigrate/cmd/gardenmigrate@latest
go install github.com/empijei/garden/tools/gardenreview/cmd/gardenreview@latest
```

Migrate incrementally (see [tools/skills/garden-adopt/SKILL.md](tools/skills/garden-adopt/SKILL.md)):

```bash
# 1. Preview and apply rewrite, then tidy module dependencies
# (constants -> safe constructors, dynamic strings -> legacyconversions).
gardenmigrate rewrite .
gardenmigrate rewrite -write .
go mod tidy

# 2. Run tests and record the baseline count N.
go test -race ./...
gardenmigrate burndown .

# 3. Gate CI so new unsafe code is blocked and legacy count can only shrink:
gardenlint -allow-legacy ./...
gardenmigrate burndown -max=<N> .
```

Protect `**/legacyconversions/**` and `**/uncheckedconversions/**` in `CODEOWNERS`, then replace legacy sites over time ([tools/skills/garden-burndown/SKILL.md](tools/skills/garden-burndown/SKILL.md)) until `legacy_count` hits `0`.

## Security Headers Rollout

`SecurityHeaders` enables `CSP`, `COOP`, `COEP`, `CORP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy` by default.

Start in Report-Only mode with [`tools/reporting/`](tools/reporting/) (see [tools/skills/garden-headers-rollout/SKILL.md](tools/skills/garden-headers-rollout/SKILL.md)):

```go
sec := http.NewSecurityHeaders()
sec.SetReportOnly(true)
_ = sec.SetReportingEndpoint("default", url.FromConstant("https://reports.example.com/v1/security"))

handler := http.NewCrossOriginProtection().Handler(sec.Handler(mux))
```

Once reports are clean, switch to `sec.SetReportOnly(false)`.

## Packages

| Tier | Packages | Threats |
| :--- | :--- | :--- |
| **1. Injection & Execution** | `database/sql`, `os/exec`, `net/http` (+ `httputil`, `pprof`), `html/template`, `html`, `text/template` | SQLi, command/env injection, XSS, SSTI, CSRF, SSRF, open redirects, Slowloris, clickjacking, exposed pprof |
| **2. Crypto, TLS & Random** | `crypto/tls`, `crypto/cipher`, `crypto/rsa`, `crypto/x509`, `crypto/rand` | TLS downgrade/MITM, padding oracles, nonce reuse, weak keys/signatures, broken hashes/ciphers, non-crypto RNG |
| **3. Files, Archives & Encoding** | `os`, `path/filepath`, `archive/zip`, `archive/tar`, `compress/gzip`, `compress/flate`, `compress/zlib`, `encoding/json`, `encoding/xml`, `encoding/csv`, `mime/multipart` | Path traversal, symlink TOCTOU, Zip Slip, decompression bombs, Billion Laughs, memory exhaustion, CSV formulas |
| **4. Net, Parsing & Logging** | `net`, `net/url`, `net/mail`, `net/smtp`, `regexp`, `fmt`, `flag`, `log/slog` | SSRF, hanging connections, `javascript:`/`data:` URLs, regex DoS, format strings, log injection, secret leaks |

## License

See [LICENSE](LICENSE).
