# TODO 2 — Web Security Guidelines Parity (`garden/net/http`)

**Goal:** Close the remaining gaps between `garden/net/http` and the *Web Security Guidelines for Google Frontends* while preserving `garden`'s core invariants (zero external dependencies, compile-time trust boundaries, `http.CrossOriginProtection`-style middleware ergonomics, and Report-Only rollout support).

---

## Missing & Partial Features to Implement

### 1. Nonce-Based Strict CSP & Dual-Header Allowlist CSP
- **Gap:** `DefaultCSP` is currently a static `'self'` allowlist (`script-src 'self'`), `SetCSP` only accepts a compile-time `stringConstant` (preventing per-request nonces), and `SecurityHeaders.Apply` uses `Header.Set` (preventing a second allowlist CSP header alongside a Strict CSP).
- **Work:**
  - [x] Generate a per-request cryptographic nonce (using `garden/crypto/rand`, ≥ 128 bits, base64-encoded) in `SecurityHeaders` middleware and attach it to `r.Context()` with a typed accessor (e.g., `CSPNonce(ctx context.Context) string`).
  - [x] Emit a nonce-based Strict CSP by default (`script-src 'nonce-<...>' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; ...`) with an option to fall back to static `'self'` CSP when no inline/dynamic scripts are used.
  - [x] Support emitting a **second, independent allowlist CSP header** (`Header.Add("Content-Security-Policy", ...)`) for 3rd-party script blocking (e.g., `SetAllowlistCSP(stringConstant)` / `AddCSPPolicy(stringConstant)`), including `Content-Security-Policy-Report-Only` support for both headers.
  - [x] Add `garden/html/template` integration helper(s) so templates can safely inject the request nonce into `<script nonce="...">` attributes without weakening sealed-type invariants.

### 2. Trusted Types Enforcement (Server-Side CSP Directive)
- **Gap:** `DefaultCSP` does not include `require-trusted-types-for 'script'` or a `trusted-types` policy allowlist.
- **Work:**
  - [x] Enable `require-trusted-types-for 'script'` in `DefaultCSP` (respecting `SetReportOnly(true)` via `Content-Security-Policy-Report-Only` for staged rollouts).
  - [x] Provide a typed `SetTrustedTypesPolicies(...stringConstant)` (or equivalent) helper to configure the `trusted-types` directive allowlist without allowing runtime-forged directives.
  - [x] Update `skills/garden-headers-rollout` and `reporting/` triage guidance to cover Trusted Types CSP violation reports.

### 3. Full Fetch Metadata Resource Isolation Policy
- **Gap:** `http.CrossOriginProtection` only validates `Sec-Fetch-Site` on **state-changing** (non-safe) methods for CSRF. Cross-site `GET`/`HEAD` subresource requests are not filtered, leaving XSSI, XS-Leaks, and Spectre side-channel gaps.
- **Work:**
  - [x] Add a `ResourceIsolation` middleware (or integrate into `ProtectHandler` / `NewServer`) modeled on `http.CrossOriginProtection` (`NewResourceIsolation()`, `.Handler(h)`, `.AddInsecureBypassPattern(pattern)`, `.SetReportOnly(bool)`).
  - [x] Inspect `Sec-Fetch-Site`, `Sec-Fetch-Mode`, and `Sec-Fetch-Dest` on **all** requests (including `GET`/`HEAD`):
    - Allow when `Sec-Fetch-Site` is absent (older browsers / non-browser clients) or `same-origin`, `same-site`, or `none`.
    - Allow simple top-level navigations (`Sec-Fetch-Mode: navigate` with `GET`/`HEAD` and non-framing `Sec-Fetch-Dest` such as `document`).
    - Allow explicitly configured CORS / public endpoints via allowlist or bypass patterns.
    - Reject cross-site subresource requests (e.g., `no-cors` / `script` / `image` / `fetch`) with `403 Forbidden` (or log/report in Report-Only mode).

### 4. Fetch Metadata Framing Isolation Policy
- **Gap:** Clickjacking is mitigated via response headers (`X-Frame-Options: DENY`, `frame-ancestors 'none'`), but the server still processes and returns responses to cross-origin framing requests, exposing XS-Leak side channels.
- **Work:**
  - [x] Supplement Fetch Metadata checks to reject cross-origin/cross-site requests where `Sec-Fetch-Dest` is a framing destination (`iframe`, `frame`, `embed`, `object`, `fencedframe`) with `403 Forbidden` before invoking the handler.
  - [x] Provide explicit opt-in framing allowlisting per route pattern (paired with matching `frame-ancestors` / `X-Frame-Options` configuration) and Report-Only mode for rollout.

### 5. Hostname Validation
- **Gap:** `garden/net/http` does not validate `r.Host` against an allowlist of expected hostnames, leaving services exposed to hostname rerouting, DNS rebinding, and host-header injection.
- **Work:**
  - [x] Add a `HostValidation` middleware (`NewHostValidation(allowedHosts ...stringConstant)` or `Server.SetAllowedHosts(...)`) that canonicalizes `r.Host` (handling IPv6 brackets and ports safely) and rejects unrecognized or malformed `Host` headers with `400 Bad Request` / `421 Misdirected Request`.
  - [x] Reject duplicate/conflicting `Host` headers and reject empty `Host` on HTTP/1.1+.
  - [x] Support explicit wildcard/subdomain patterns only via opt-in (default exact match).

### 6. Origin-Scoped Cookies (OSID / `__Host-` Prefix)
- **Gap:** `SetSecureCookie` enforces `Secure`, `HttpOnly`, and `SameSite=Lax`, but does not enforce origin-scoping (`__Host-` prefix, empty `Domain`, `Path=/`), allowing sibling subdomains to share or plant cookies.
- **Work:**
  - [x] Add `SetOriginScopedCookie(w ResponseWriter, c *Cookie) error` (or enforce origin-scoping by default with an explicit opt-out helper for cross-subdomain cookies):
    - Require cookie name to start with `__Host-` (or automatically validate/enforce it).
    - Enforce `Secure: true`, `HttpOnly: true`, `Domain == ""` (reject non-empty `Domain`), and `Path == "/"` (reject non-root `Path`).
    - Default `SameSite` to `SameSiteLaxMode` (or `SameSiteStrictMode`).
  - [x] Add a `gardenlint` check or warning if raw `http.SetCookie` is called or if `SetSecureCookie` is used with a non-empty `Domain` without explicit opt-in.

---

## Verification Plan

For each item above, add:
1. **Compile-fail tests (`internal/compiletest`)**: verify runtime `string` values cannot be passed to `stringConstant`-guarded CSP, Trusted Types policy, or allowed-host APIs.
2. **Adversarial runtime tests (`go test -race ./...`)**:
   - Unique per-request nonces and dual CSP header emission (both Enforce and Report-Only).
   - Cross-site `GET` subresource (`Sec-Fetch-Site: cross-site`, `Sec-Fetch-Mode: no-cors`) and cross-site framing (`Sec-Fetch-Dest: iframe`) blocked with `403`, while top-level `navigate` (`Sec-Fetch-Dest: document`) and `same-origin` requests succeed.
   - Spoofed/malformed `Host` headers rejected (`evil.example`, `example.com:80@evil.com`, empty host).
   - Origin-scoped cookie rejections for non-`__Host-` names, non-empty `Domain`, or non-`/` `Path`.
3. **Linter tests (`cmd/gardenlint`)**: ensure no new bypass paths are introduced around `ResponseWriter` or cookie setting.
