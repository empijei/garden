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
   - Adjust module dependencies after rewriting: `go mod tidy`
   - This swaps supported stdlib imports (`database/sql`, `os/exec`, `regexp`, `os`, `net/url`, `html/template`, `text/template`, `fmt`) to `github.com/empijei/garden/...`, wraps compile-time string constants in safe constructors (`sql.New`, `exec.NewCommand`, `regexp.FromConstant`, `os.PathFromConstant`), and wraps dynamic expressions in `legacyconversions.RiskilyAssume*`.
3. **Fix remaining manual migration surfaces**
   - Replace `http.DefaultServeMux` / `http.DefaultClient` / `http.ListenAndServe` with `garden/net/http.NewServeMux()`, `NewClient()`, and `NewServer(addr, handler)`.
   - Replace raw writes to `http.ResponseWriter` (`w.Write`, `io.WriteString`, `fmt.Fprintf`, `io.Copy`) with `garden/net/http`'s `WriteHTML`, `WriteJSON`, `WriteText`, `WriteNoContent`, `Error`, or `Redirect`.
   - Replace stdlib `net/http/pprof` blank imports with explicit `garden/net/http/pprof.Register(adminMux)` on an internal/authenticated server.
   - Replace banned crypto (`crypto/md5`, `crypto/sha1`, `crypto/des`, `crypto/rc4`, `math/rand`) and `encoding/gob` imports with modern equivalents.
4. **Verify build and record the ratchet baseline**
   - Run `go test -race ./...`.
   - Generate the checked-in baseline file: `gardenmigrate burndown -write-baseline=.garden-baseline.json .`
5. **Lock in CI gates & coding-agent guardrails**
   - Run `gardenlint -baseline=.garden-baseline.json ./...` on every PR so pre-existing sites are tolerated while any newly introduced `legacyconversions`/`uncheckedconversions` site fails immediately.
   - Run `gardenreview -range=origin/main...HEAD -format=github -require-audit-comment` on PRs to flag new escape hatches and prevent manual inflation of `.garden-baseline.json`.
   - Copy `tools/templates/CODEOWNERS.tmpl` rules into `CODEOWNERS` and append `tools/templates/AGENTS.md.tmpl` into your repository's `AGENTS.md` / `CLAUDE.md` so coding agents never add post-adoption escape hatches.
6. **Follow up**
   - Hand off incremental debt cleanup to the `garden-burndown` skill.
   - Roll out `web.dev/security` headers safely via the `garden-headers-rollout` skill.
