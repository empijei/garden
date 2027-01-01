# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Primary users are Go security and platform engineers evaluating `garden` for adoption across a team or organization. They need to verify how compile-time trust boundaries work, assess stdlib package coverage and threat mitigations, inspect idiomatic Go usage, and see a realistic incremental migration and CI gating path for existing repositories.

## Product Purpose

`garden` (`github.com/empijei/garden`) is a hardened, zero-dependency replacement for the Go standard library (`g-harden` -> `garden`). Its documentation site (`docs/`) explains the security model, provides copy-ready Go usage examples across package tiers, and documents the incremental adoption workflow (`gardenmigrate`, `gardenlint`, `gardenreview`, `CODEOWNERS`, baseline burndown, and `SecurityHeaders` rollout).

Success means a skeptical Go security or platform engineer can quickly verify the compile-time guarantees, evaluate operational fit for their org, and find the exact APIs and migration commands without wading through marketing fluff.

## Positioning

Unlike linters that only bolt heuristic rules onto `database/sql` or `net/http`, `garden` mirrors the Go stdlib import layout (`github.com/empijei/garden/<stdlib-path>`) and uses Go's type system (`stringConstant` sealed types like `TrustedSQL`, `TrustedHTML`, `TrustedPath`) so unsafe runtime strings fail to compile. Escape hatches are isolated in `legacyconversions` (migration debt) and `uncheckedconversions` (audited runtime strings) for `CODEOWNERS` gating and CI burndown.

## Operating Context

Readers arrive from GitHub, GoDoc (`pkg.go.dev/github.com/empijei/garden`), security reviews, or internal RFCs. They cross-reference code snippets against Go stdlib conventions, inspect `go doc` output, and evaluate CI enforcement (`gardenlint`, `gardenmigrate burndown`, `gardenreview`, `tools/reporting/`).

## Capabilities and Constraints

- **Stack constraint:** Vanilla static HTML, CSS, and progressive-enhancement JS in `docs/` (zero build step, zero runtime JS/CSS frameworks).
- **Site scope:** Four pages sharing one cohesive system: `docs/index.html` (Overview), `docs/philosophy.html` (Philosophy), `docs/usage.html` (Usage), and `docs/adoption.html` (Adoption).
- **Go version requirements:** Core `garden` library requires Go 1.25+ (zero external dependencies); `garden/tools` CLI module requires Go 1.26+.
- **License:** Apache License 2.0.
- **Terminology:** Preserve exact package paths, sealed type names (`TrustedSQL`, `TrustedHTML`, `TrustedURL`, `TrustedResourceURL`, `TrustedCommand`, `TrustedPath`, `TrustedTemplate`, `TrustedRegex`), subpackage names (`legacyconversions`, `uncheckedconversions`), and CLI names (`gardenlint`, `gardenmigrate`, `gardenreview`).

## Brand Commitments

- **Name:** `garden` (lowercase in code and brand wordmark; derived from `g-harden`).
- **Voice:** Direct, technical, grounded, human — written by Go engineers for Go engineers, not SaaS marketing copy.
- **Documentation craft bar:** Standard Go developer documentation sitting alongside `go.dev` and `pkg.go.dev` — familiar, calm, high-craft reference layout without marketing gimmicks.
- **Confirmed assets:** Keep `docs/assets/favicon.svg` (picket-fence shield with sprouting leaf), `docs/assets/gopher-peek.svg` (Go gopher peeking over a picket fence), and `docs/assets/garden-fence.jpg` on the Overview page above the primary action. Drop the remaining raster illustrations (`garden-hero.jpg`, `garden-tending.jpg`, `garden-cookbook.jpg`, `garden-greenhouse.jpg`) from the documentation pages.

## Evidence on Hand

- Full technical content, code comparisons, package tier tables, CLI references, and migration steps exist in `docs/index.html`, `docs/philosophy.html`, `docs/usage.html`, `docs/adoption.html`, and `README.md`.
- Confirmed SVG assets: `docs/assets/favicon.svg`, `docs/assets/gopher-peek.svg`.
- **Absences not to fabricate:** No invented adoption counts, customer logos, benchmarks, testimonials, or unverified CVE statistics.

## Product Principles

1. **Prove with compiler errors and Go code, not slogans.** Let concrete before/after Go snippets and real CLI commands carry the argument.
2. **Respect the reader's time and technical fluency.** Structure for fast scanning, clear hierarchy, and effortless cross-page wayfinding.
3. **Keep escape hatches and tradeoffs explicit.** Never hide migration friction or manual rewrite steps; honesty builds trust with security engineers.
4. **Stay zero-dependency in spirit and implementation.** The documentation site itself should be lightweight, fast, and vanilla.
