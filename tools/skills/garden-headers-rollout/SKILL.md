---
name: garden-headers-rollout
description: "Roll out garden/net/http SecurityHeaders (CSP, COOP, COEP, CORP, HSTS, Referrer-Policy, Permissions-Policy) in Report-Only mode, collect violations with github.com/empijei/garden/tools/reporting, triage breakages, and graduate to enforcement."
---

# Roll Out `web.dev/security` Headers Safely

Use this skill to deploy `garden/net/http`'s `SecurityHeaders` middleware without breaking production pages, third-party scripts, or cross-origin embeds.

## Procedure

1. **Deploy the collector endpoint**
   - Mount `reporting.NewHandler(reporting.Config{Sink: ..., AllowedOrigins: ...})` from `github.com/empijei/garden/tools/reporting` (in the `tools` module) on an endpoint reachable by browsers (e.g., `https://reports.example.com/v1/security`).
   - Use `reporting.NewSlogSink(logger)` for structured logs and/or `reporting.NewMemorySink` in staging for `Summary()` aggregation.
2. **Enable Report-Only mode first**
   - Configure `garden/net/http.NewSecurityHeaders()`:
     ```go
     sec := http.NewSecurityHeaders()
     sec.SetReportOnly(true)
     if err := sec.SetReportingEndpoint("default", url.FromConstant("https://reports.example.com/v1/security")); err != nil {
         return err
     }
     handler := http.NewCrossOriginProtection().Handler(sec.Handler(mux))
     ```
   - This emits `Content-Security-Policy-Report-Only`, `Cross-Origin-Opener-Policy-Report-Only`, `Cross-Origin-Embedder-Policy-Report-Only`, and `Reporting-Endpoints` while letting traffic continue unimpeded.
3. **Triage collected reports**
   - Group violations by `(type, effective_directive, blocked_origin)` (e.g. via `MemorySink.Summary()` or log queries).
   - For **`csp-violation` (Strict CSP & allowlist CSP)**: inject per-request nonces from `http.CSPNonce(r.Context())` into `<script nonce="...">` (using `template.ScriptTagWithNonce` / `template.ScriptSrcWithNonce`), or call `sec.SetStaticCSP(true)` if the app has no inline/dynamic scripts. Pair with `sec.SetAllowlistCSP("script-src 'self' ...")` to block 3rd-party scripts via a second allowlist CSP header.
   - For **`csp-violation` (`require-trusted-types-for` / `trusted-types`)**: configure allowed DOM policy names via `sec.SetTrustedTypesPolicies("default", "app-policy")` and refactor raw `.innerHTML`/DOM sink writes to Trusted Types policies before flipping to enforcement (or temporarily call `sec.DisableTrustedTypes()` with a tracking ticket).
   - For **`coep`**: add `Cross-Origin-Resource-Policy` (`same-origin` or `cross-origin`) or CORS headers on subresources that legitimately need cross-origin embedding.
   - For **`coop`**: if OAuth/payment popups must retain `window.opener`, adjust `SetCOOP("same-origin-allow-popups")`.
   - For **Fetch Metadata Resource & Framing Isolation**: roll out `ri := http.NewResourceIsolation()` with `ri.SetReportOnly(true)` and `ri.SetOnViolation(...)`, exempting intentionally framed routes with `ri.AllowFramingPattern(...)` or public CORS endpoints with `ri.AddInsecureBypassPattern(...)` before flipping `ri.SetReportOnly(false)`.
   - For specific legacy routes that cannot yet comply, add narrow `sec.AddInsecureBypassPattern("/legacy/...")` entries with a tracking ticket.
4. **Graduate to enforcement**
   - Once Report-Only violations drop to zero across representative traffic, flip `sec.SetReportOnly(false)`.
   - Keep `Reporting-Endpoints` active to catch regressions continuously.
