---
name: garden-adopt
description: "Blanket-adopt github.com/empijei/garden in an existing Go codebase using gardenmigrate, wrap dynamic sinks in legacyconversions, enable gardenlint as a CI ratchet, and gate escape hatches."
---

# Adopt `garden` (Ratchet Onboarding)

Use this skill to move an existing Go repository onto `github.com/empijei/garden` in a single low-risk pass while preventing any new unsafe code from landing.

## Procedure

1. **Baseline checks**
   - Confirm Go 1.25+ is installed (`go version`) and the repository tests currently pass (`go test ./...`).
2. **Run the automated rewrite**
   - Dry-run: `gardenmigrate rewrite .`
   - Apply: `gardenmigrate rewrite -write .`
   - This swaps supported stdlib imports (`database/sql`, `os/exec`, `regexp`, `os`, `net/url`, `html/template`, `text/template`, `fmt`) to `github.com/empijei/garden/...`, wraps compile-time string constants in safe constructors (`sql.New`, `exec.NewCommand`, `regexp.FromConstant`, `os.PathFromConstant`), and wraps dynamic expressions in `legacyconversions.RiskilyAssume*`.
3. **Fix remaining manual migration surfaces**
   - Replace `http.DefaultServeMux` / `http.DefaultClient` / `http.ListenAndServe` with `garden/net/http.NewServeMux()`, `NewClient()`, and `NewServer(addr, handler)`.
   - Replace raw writes to `http.ResponseWriter` (`w.Write`, `io.WriteString`, `fmt.Fprintf`, `io.Copy`) with `garden/net/http`'s `WriteHTML`, `WriteJSON`, `WriteText`, `WriteNoContent`, `Error`, or `Redirect`.
   - Replace stdlib `net/http/pprof` blank imports with explicit `garden/net/http/pprof.Register(adminMux)` on an internal/authenticated server.
   - Replace banned crypto (`crypto/md5`, `crypto/sha1`, `crypto/des`, `crypto/rc4`, `math/rand`) and `encoding/gob` imports with modern equivalents.
4. **Verify build and record the ratchet baseline**
   - Run `go test -race ./...`.
   - Capture current debt: `gardenmigrate burndown .` (record `N = legacy_count`).
5. **Lock in CI gates**
   - Run `gardenlint -allow-legacy ./...` on every PR so no new unhardened stdlib imports, `~string` generic constructor bypasses, or raw `ResponseWriter` writes can be introduced.
   - Run `gardenmigrate burndown -max=<N> .` on every PR so `legacyconversions` debt can only shrink.
   - Add a `CODEOWNERS` entry covering `**/legacyconversions/**` and `**/uncheckedconversions/**` (or gate them with review rules).
6. **Follow up**
   - Hand off incremental debt cleanup to the `garden-burndown` skill.
   - Roll out `web.dev/security` headers safely via the `garden-headers-rollout` skill.
