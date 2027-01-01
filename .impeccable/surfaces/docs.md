---
version: 1
slug: "docs"
primary_target: "docs"
related_targets: ["docs/index.html","docs/philosophy.html","docs/usage.html","docs/adoption.html"]
---

# Surface Brief: docs

- **Scope:** All four static documentation pages (`docs/index.html`, `docs/philosophy.html`, `docs/usage.html`, `docs/adoption.html`) sharing `docs/styles.css` and `docs/app.js`.
- **Mode:** Read
- **Audience:** Go security and platform engineers evaluating `garden` for team or org adoption.
- **Job:** Verify compile-time trust boundaries, inspect stdlib package coverage and idiomatic usage, and evaluate the incremental migration and CI gating path.
- **Proof:** Real Go compiler error vs. safe parameterized code comparisons, 4-tier package reference tables, real CLI flags and CI YAML/CODEOWNERS templates.
- **Constraints:** Vanilla HTML, CSS, and progressive-enhancement JS (zero dependencies, zero build step). Keep `favicon.svg` and `gopher-peek.svg`; omit the large raster illustrations. Craft bar: `go.dev` / `pkg.go.dev`.

## Direction contract

- **THESIS:** A calm, authoritative Go standard-library documentation site modeled on `go.dev` and `pkg.go.dev` that opens directly on verifiable compiler errors and package coverage, refusing SaaS marketing hero sections, AI raster illustrations, and card-grid fluff.
- **OWN-WORLD:** Crisp white reading ground (`#ffffff`), cool-gray navigation sidebar (`#f6f8fa`), deep slate ink (`#111827`), forest-green functional accent (`#166534` / `#15803d`), and high-contrast muted crimson (`#b91c1c`) strictly for compile-fail markers; unified top bar + left sidebar shell across all four pages with system sans-serif prose (65–72ch) and clean monospace code panels, plus a matching dark theme.
- **STORY:** A Go security engineer lands on Overview, immediately sees a dynamic SQL string rejected by the Go compiler next to the safe `TrustedSQL` call, scans the 4-tier package coverage table and 4-step CI ratchet, and navigates via the persistent sidebar into Philosophy, Usage, or Adoption to copy real Go code and CI configs.
- **FIRST VIEWPORT:** Sticky 56px light header (`garden` mark, 4 page links, GitHub/GoDoc links, theme toggle) over a two-column docs shell: 248px left sidebar (Documentation pages + On this page anchors) beside a calm reading column opening on `garden`, its one-sentence stdlib summary, copyable `go get github.com/empijei/garden` command with primary links to Adoption and Usage, and the interactive tabbed SQL / HTTP / Path Traversal compile-time proof immediately visible above the fold.
- **FORM:** The usual (category standard chosen on the decision page, calibrated to `go.dev` / `pkg.go.dev` craft bar), canon standing exit, `seed:ed26c9c3a426d600`.
- **FINISH:** "unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance"
