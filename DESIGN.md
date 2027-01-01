---
name: garden Documentation
description: Calm, zero-dependency Go standard library documentation calibrated to go.dev and pkg.go.dev.
colors:
  paper-ground: "#ffffff"
  sidebar-mist: "#f6f8fa"
  subtle-surface: "#f8fafc"
  ink-primary: "#111827"
  ink-secondary: "#374151"
  ink-muted: "#57606a"
  rule-hairline: "#e5e7eb"
  rule-strong: "#d0d7de"
  pine-accent: "#166534"
  pine-hover: "#14532d"
  pine-tint: "#ecfdf3"
  pine-border: "#bbf7d0"
  compiler-red: "#b91c1c"
  compiler-red-tint: "#fef2f2"
  compiler-red-border: "#fecaca"
  warning-amber: "#92400e"
  warning-amber-tint: "#fffbeb"
  warning-amber-border: "#fde68a"
  dark-ground: "#0d1117"
  dark-surface: "#161b22"
  dark-ink: "#e6edf3"
  dark-pine: "#3fb950"
  dark-pine-solid: "#238636"
typography:
  headline:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, \"Helvetica Neue\", Arial, sans-serif"
    fontSize: "2.15rem"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.02em"
  section-heading:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, \"Helvetica Neue\", Arial, sans-serif"
    fontSize: "1.375rem"
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: "-0.02em"
  sub-heading:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, \"Helvetica Neue\", Arial, sans-serif"
    fontSize: "1.05rem"
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: "-0.02em"
  body:
    fontFamily: "-apple-system, BlinkMacSystemFont, \"Segoe UI\", Roboto, \"Helvetica Neue\", Arial, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.62
  code:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, \"Liberation Mono\", monospace"
    fontSize: "0.845rem"
    lineHeight: 1.58
rounded:
  sm: "4px"
  md: "6px"
  pill: "999px"
spacing:
  header: "56px"
  sidebar: "248px"
  content-pad-x: "40px"
  section-gap: "40px"
components:
  button-primary:
    backgroundColor: "{colors.pine-accent}"
    textColor: "{colors.paper-ground}"
    rounded: "{rounded.md}"
    padding: "8px 15px"
  button-primary-hover:
    backgroundColor: "{colors.pine-hover}"
    textColor: "{colors.paper-ground}"
  button-secondary:
    backgroundColor: "{colors.paper-ground}"
    textColor: "{colors.ink-primary}"
    rounded: "{rounded.md}"
    padding: "8px 15px"
  install-bar:
    backgroundColor: "{colors.sidebar-mist}"
    textColor: "{colors.ink-primary}"
    rounded: "{rounded.md}"
    padding: "4px 6px 4px 12px"
  code-panel-pass:
    backgroundColor: "{colors.pine-tint}"
    textColor: "{colors.pine-accent}"
    padding: "8px 14px"
  code-panel-fail:
    backgroundColor: "{colors.compiler-red-tint}"
    textColor: "{colors.compiler-red}"
    padding: "8px 14px"
---

# Design System: garden Documentation

## Overview
**Creative North Star: "The Standard Library Reference"**

`garden` documentation is built to sit naturally alongside `go.dev` and `pkg.go.dev`. It treats the reader as a skeptical Go security or platform engineer who wants to verify compile-time guarantees, inspect package coverage, and copy idiomatic code without wading through SaaS marketing scaffolds.

The system rejects oversized hero banners, decorative raster illustrations, alternating colored bands, and card grids. Every page shares one persistent documentation shell—a quiet top header, a cool-gray left navigation and on-page index rail, and a calm white reading column where compiler errors and reference tables carry the page.

**Key Characteristics:**
- Pure vanilla HTML, CSS, and progressive-enhancement JavaScript with zero external font or framework dependencies.
- One unified two-column documentation shell across Overview, Philosophy, Usage, and Adoption.
- Semantic color restricted to functional roles: deep forest pine for active navigation and passing Go proofs, muted crimson strictly for compile-time rejections.
- Light paper ground by default with a high-contrast dark slate theme toggled in the header and persisted locally.

## Colors
Restrained neutral surfaces paired with a single forest-pine functional accent and muted crimson reserved for compile-fail markers.

### Primary
- **Pine Accent** (`#166534`): Primary links, active navigation underlines, passing code headers, and primary actions in light mode; shifts to `#3fb950` text / `#238636` solid buttons in dark mode.
- **Pine Tint** (`#ecfdf3`): Active sidebar pill background, passing code panel header tint, and copied-button confirmation fill.

### Semantic
- **Compiler Red** (`#b91c1c`): Compile-error panel headers and compiler diagnostic comments (`#f85149` in dark mode).
- **Warning Amber** (`#92400e`): Warning callout titles and borders (`#d29922` in dark mode).

### Neutral
- **Paper Ground** (`#ffffff`): Main reading canvas and top header (`#0d1117` in dark mode).
- **Sidebar Mist** (`#f6f8fa`): Left navigation rail, code block surface, table headers, and footer ground (`#161b22` in dark mode).
- **Ink Primary** (`#111827`): Headings, inline code, and table lead cells (`#e6edf3` in dark mode).
- **Ink Secondary** (`#374151`): Body prose and list items (`#c9d1d9` in dark mode).
- **Ink Muted** (`#57606a`): Inactive navigation links, metadata, and table labels (`#8b949e` in dark mode).
- **Rule Hairline** (`#e5e7eb`) and **Rule Strong** (`#d0d7de`): Structural 1px dividers and panel borders (`#30363d` / `#484f58` in dark mode).

### Named Rules
**The Proof-Only Color Rule.** Color never decorates empty chrome; pine marks active navigation and passing code, and crimson appears exclusively on code that fails to compile or fails `gardenlint`.

## Typography
**System UI Sans & System Monospace:** Native platform sans-serif (`-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`) for headings and prose paired with native monospace (`ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`) for Go code, CLI flags, and package paths. Zero webfont fetches keep page loads instant and zero-dependency.

### Hierarchy
- **Headline (`h1`)** (700, `2.15rem` / `1.75rem` mobile, line-height `1.25`, tracking `-0.02em`): Page title above the opening lead paragraph.
- **Section Heading (`h2`)** (600, `1.375rem`, line-height `1.25`, tracking `-0.02em`, `2.6rem` top margin, bottom hairline rule): Major section breaks with hover/focus `#` permalink anchors.
- **Sub-Heading (`h3`)** (600, `1.05rem`, line-height `1.25`): Subsection titles, invariant titles, and CLI tool headers.
- **Body (`p`, `li`)** (400, `1rem`, line-height `1.62`, measure capped at `70ch`): Calm running prose.
- **Code (`pre`, `code`)** (400, `0.845rem` standalone / `0.785rem` side-by-side comparison panels, line-height `1.58`, `tab-size: 4`): Syntax-tinted Go snippets and shell commands.

## Layout
Two-column documentation shell capped at `1440px` (`248px` sticky left sidebar + `minmax(0, 1fr)` main column). Main content is capped at `1080px` (`36px 40px 56px` padding on desktop, `28px 20px 48px` below `900px`) so side-by-side Go compiler proofs fit unclipped while prose stays constrained to `70ch`.

Breakpoints:
- `1080px`: Side-by-side compiler proofs stack to 1 column; 4-step ratchet wraps to 2 columns.
- `900px`: Top primary nav collapses; left sidebar becomes a slide-over drawer with backdrop and Escape dismissal.
- `640px`: Spec grids, ratchet steps, and pager stack to 1 column; reference tables transform into stacked labeled rows via `data-label`.

## Elevation & Depth
Flat tonal layering with 1px hairline rules (`#e5e7eb` / `#d0d7de`). No drop shadows on content surfaces, cards, or tables. The sole shadow in the system is `0 12px 32px rgba(0, 0, 0, 0.14)` on the mobile slide-over navigation drawer when open.

## Shapes
Restrained technical radii: `6px` (`--radius`) on buttons, code panels, install bar, callouts, and pager links; `4px` (`--radius-sm`) on inline code spans and copy buttons; `999px` on the header Go version badge and circular step counters. Reference tables use horizontal top/bottom rules (`1px solid var(--border-strong)`) with zero outer box border.

## Components
- **Top Header:** Sticky `56px` bar (`#ffffff` ground, `1px` bottom border) holding the `favicon.svg` brand mark, `Go 1.25+` version pill, 4 page links with `2px` pine bottom indicator on `aria-current="page"`, external `GitHub`/`GoDoc` links, and a light/dark icon toggle.
- **Documentation Sidebar:** Sticky `248px` cool-gray rail (`#f6f8fa`) with page navigation (`#ecfdf3` active pill), `On this page` scrollspy anchor list (`2px` pine left border on `.is-active`), and module footer metadata.
- **Install Bar & Copy Button:** Inline bordered monospace container (`go get github.com/empijei/garden`) with integrated `Copy` button showing `Copied` confirmation and polite `aria-live` announcement.
- **Compiler Proof Panels:** Tabbed (`SQL Injection`, `HTTP & XSS`, `Path Traversal`, keyboard-navigable with arrow keys) two-column panels with full `1px` border, status-tinted top header (`is-bad` red / `is-good` pine), inline SVG check/cross icon, and integrated `Copy` button in the panel header.
- **Ruled Spec Grid & Ratchet List:** Border-top two-column definition lists and `tabular-nums` numbered 4-step sequences replacing boxed cards.
- **Reference Tables:** Full-width horizontal-rule tables with sticky-free clean headers on desktop and progressive `data-label` stacked rows below `640px`.
- **Page Pager & Footer:** Two-column `Previous` / `Next` border links above a quiet `#f6f8fa` footer with `gopher-peek.svg` tucked cleanly above the top border.

## Do's and Don'ts

### Do:
- **Do** keep every documentation page inside the unified `.site-header` + `.docs-shell` (`.docs-sidebar` + `.docs-main`) layout.
- **Do** open documentation pages directly on technical substance (title, one-sentence summary, install command, and real Go code or tables).
- **Do** constrain prose (`p`, `ul`, `ol`) to `70ch` while allowing side-by-side code comparisons and reference tables to use the full `1080px` content width.
- **Do** keep the stack 100% vanilla HTML, CSS, and progressive-enhancement JS with zero external font or runtime dependencies.

### Don't:
- **Don't** add SaaS hero banners, large decorative raster illustrations, or alternating full-bleed colored marketing sections.
- **Don't** place eyebrows/kickers above headings or wrap every feature in drop-shadowed cards.
- **Don't** use one-sided colored stripes on rounded callout boxes; use full borders with subtle surface tints.
- **Don't** use emoji or raw Unicode glyphs as UI icons; use crisp inline SVGs in consistent `2px` stroke weight.
