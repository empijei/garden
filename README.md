# garden

A hardened, zero-dependency replacement for the Go standard library (Go 1.25+).

`garden` mirrors stdlib import paths (`github.com/empijei/garden/<pkg>`). Sensitive sinks take compile-time string constants instead of raw `string` (inspired by [`safesql`](https://github.com/google/go-safeweb/tree/master/safesql)), broken crypto and unsafe defaults are removed, and `gardenlint` enforces usage in CI.

## Install

```bash
go get github.com/empijei/garden
```

## Example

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

var pageTmpl = template.Must(
	template.New("home").Parse(template.TemplateFromConstant(`<h1>Hello {{.User}}</h1>`)),
)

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

	// Explicit pprof mount (no init() side effects on DefaultServeMux).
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

func findUser(ctx context.Context, db *sql.DB, id int64) *sql.Row {
	// Only compile-time constants compile; runtime strings fail type-checking.
	return db.QueryRowContext(ctx, sql.New("SELECT name FROM users WHERE id = ?"), id)
}
```

## What changes

- **Compile-time safe sinks:** SQL, commands, HTML/templates, URLs, regexes, format strings, and static paths take sealed types built from string constants (`sql.New`, `exec.NewCommand`, `os.PathFromConstant`, etc.) or safe combinators (`Concat`, `Join`, `os.Root`).
- **Isolated escape hatches:** Migration bypasses live in `legacyconversions`; audited runtime boundaries live in `uncheckedconversions`. Both are easy to grep and gate in `CODEOWNERS`.
- **Safer defaults:** Drops broken crypto (`md5`, `sha1`, `des`, `rc4`, `dsa`), unauthenticated cipher modes, `http.DefaultServeMux`, `http.DefaultClient`, `pprof` `init()` hooks, and `encoding/gob`. Enables timeouts, SSRF IP blocking, TLS 1.3 default, `os.Root` confinement, bounded decoders, and `SecurityHeaders`.
- **Static checks:** `gardenlint` bans direct imports of replaced/unsafe stdlib packages, blocks the Go generics `~string` bypass, and requires typed `http.ResponseWriter` helpers (`WriteHTML`, `WriteTemplate`, `WriteJSON`, `WriteText`, `ServeSafeFile`).

## Migrating an existing repo

Install the CLIs from the nested `tools/` module (Go 1.26+):

```bash
go install github.com/empijei/garden/tools/gardenlint/cmd/gardenlint@latest
go install github.com/empijei/garden/tools/gardenmigrate/cmd/gardenmigrate@latest
go install github.com/empijei/garden/tools/gardenreview/cmd/gardenreview@latest
```

Rewrite imports, record a baseline of existing dynamic call sites, and block new ones in CI:

```bash
gardenmigrate rewrite -write .
go test -race ./...
gardenmigrate burndown -write-baseline=.garden-baseline.json .

# In CI:
gardenlint -baseline=.garden-baseline.json ./...
```

Gate `**/legacyconversions/**`, `**/uncheckedconversions/**`, and `.garden-baseline.json` in `CODEOWNERS`, then burn down legacy sites until the baseline can be deleted.

## Security headers rollout

`http.SecurityHeaders` enables CSP, COOP, COEP, CORP, HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy` by default. Start in Report-Only mode with [`tools/reporting/`](tools/reporting/) before enforcing:

```go
sec := http.NewSecurityHeaders()
sec.SetReportOnly(true)
_ = sec.SetReportingEndpoint("default", url.FromConstant("https://reports.example.com/v1/security"))

handler := http.NewCrossOriginProtection().Handler(sec.Handler(mux))
```

## License

Apache 2.0. See [LICENSE](LICENSE).
