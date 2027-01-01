---
name: garden-burndown
description: "Incrementally upgrade garden legacyconversions call sites to idiomatic safe-by-construction APIs while ratcheting down the gardenmigrate burndown limit."
---

# Burn Down `garden` `legacyconversions`

Use this skill to systematically replace `legacyconversions` debt with proper compile-time-safe `garden` idioms in small, reviewable commits.

## Procedure

1. **Inventory current debt**
   - Run `gardenmigrate burndown -json .` to list every remaining `legacyconversions` call sorted by file and line.
   - Pick a single cohesive package or trust domain per PR (e.g., all `database/sql` sites in one package).
2. **Apply the domain-specific safe upgrade**
   - **`database/sql` (`RiskilyAssumeTrustedSQL`)**: Move interpolated user values into query parameters (`?` / `$1`), compose static clauses with `sql.Concat` / `sql.Join` over `sql.New("...")` literals. Never pass dynamic input to `sql.New`.
   - **`os/exec` (`RiskilyAssumeTrustedCommand`)**: Replace dynamic command strings with `exec.NewCommand("...")` literals or an explicit `switch` allowlist mapping config values to constant `TrustedCommand`s. Configure minimal env via `cmd.SetEnv(...)`.
   - **`os` (`RiskilyAssumeTrustedPath`)**: Confine dynamic relative paths inside `os.OpenRoot(os.PathFromConstant(...))` and validate segments with `garden/path/filepath.SafeRelJoin`.
   - **`net/url` (`RiskilyAssumeTrustedURL` / `RiskilyAssumeTrustedResourceURL`)**: Use `url.ParseHTTPS`, `url.ParseHTTPOrHTTPS`, `url.SanitizeRelativePath` (for same-origin redirects), or `url.ResourceWithPathSegments` (for `<script src>` / subresource paths).
   - **`html/template` & `text/template`**: Replace runtime HTML strings with `template.HTMLEscape` or compiled templates rendering `TrustedHTML`. Keep `text/template` strictly for non-HTML output.
   - **`regexp` (`RiskilyAssumeTrustedRegex`)**: Use `regexp.FromConstant` for fixed patterns or `regexp.FromLiteral` when matching user text literally.
   - **Last resort**: **Never** add new `legacyconversions` or `uncheckedconversions` autonomously to silence a compile error. If a runtime string is genuinely trusted configuration that cannot be made constant or parsed (e.g., a signed SQL query loaded from a trusted artifact), stop and ask a human security reviewer before moving it to `uncheckedconversions` with a `// garden:audit <reason>` comment and explicit `-allow-unchecked` review.
3. **Verify and tighten the ratchet**
   - Run `go test -race ./...`.
   - Regenerate and shrink `.garden-baseline.json`: `gardenmigrate burndown -write-baseline=.garden-baseline.json .` (verify net diff is strictly removals).
   - Run `gardenlint -baseline=.garden-baseline.json ./...`.
   - When `legacy_count` reaches `0`, remove `.garden-baseline.json` (or drop `-baseline` / `-allow-legacy`) so legacy escape hatches are permanently banned.
