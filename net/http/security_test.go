package http_test

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/empijei/garden/html/template"
	"github.com/empijei/garden/internal/compiletest"
	"github.com/empijei/garden/net/http"
	"github.com/empijei/garden/net/url"
)

func TestStrictCSPNoncesDualHeadersAndTrustedTypes(t *testing.T) {
	sec := http.NewSecurityHeaders()
	sec.SetAllowlistCSP("script-src 'self' https://cdn.example.com")
	if err := sec.SetTrustedTypesPolicies("default", "app-policy"); err != nil {
		t.Fatalf("SetTrustedTypesPolicies: %v", err)
	}
	if err := sec.SetTrustedTypesPolicies("bad;policy"); err == nil {
		t.Fatal("expected invalid trusted-types policy name to fail")
	}

	var nonces []string
	h := sec.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := http.CSPNonce(r.Context())
		nonces = append(nonces, nonce)
		tag, err := template.ScriptTagWithNonce(nonce, template.ScriptFromConstant("console.log('ok')"))
		if err != nil {
			t.Errorf("ScriptTagWithNonce: %v", err)
		}
		_ = http.WriteHTML(w, http.StatusOK, tag)
	}))

	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/", nil))
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))

	if len(nonces) != 2 || nonces[0] == "" || nonces[1] == "" || nonces[0] == nonces[1] {
		t.Fatalf("expected unique non-empty per-request nonces, got %q", nonces)
	}

	csps := rec1.Header().Values("Content-Security-Policy")
	if len(csps) != 2 {
		t.Fatalf("expected 2 CSP headers (Strict + Allowlist), got %d: %v", len(csps), csps)
	}
	if !strings.Contains(csps[0], "'nonce-"+nonces[0]+"' 'strict-dynamic'") {
		t.Errorf("primary CSP missing nonce + strict-dynamic: %q", csps[0])
	}
	if !strings.Contains(csps[0], "require-trusted-types-for 'script'") {
		t.Errorf("primary CSP missing require-trusted-types-for: %q", csps[0])
	}
	if !strings.Contains(csps[0], "trusted-types default app-policy") {
		t.Errorf("primary CSP missing trusted-types policies: %q", csps[0])
	}
	if !strings.Contains(csps[1], "script-src 'self' https://cdn.example.com") {
		t.Errorf("secondary allowlist CSP mismatch: %q", csps[1])
	}
	if !strings.Contains(rec1.Body.String(), `<script nonce="`+nonces[0]+`">console.log('ok')</script>`) {
		t.Errorf("rendered script tag missing nonce: %q", rec1.Body.String())
	}

	// Report-Only mode emits both policies under Content-Security-Policy-Report-Only.
	ro := http.NewSecurityHeaders()
	ro.SetReportOnly(true)
	ro.SetAllowlistCSP("script-src 'self'")
	ro.AddCSPPolicy("style-src 'self'")
	if err := ro.SetReportingEndpoint("default", url.FromConstant("https://reports.example.com/v1")); err != nil {
		t.Fatalf("SetReportingEndpoint: %v", err)
	}
	roRec := httptest.NewRecorder()
	ro.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.WriteNoContent(w, http.StatusNoContent)
	})).ServeHTTP(roRec, httptest.NewRequest(http.MethodGet, "/", nil))

	if len(roRec.Header().Values("Content-Security-Policy")) != 0 {
		t.Error("did not expect enforcing CSP headers in Report-Only mode")
	}
	roCSPs := roRec.Header().Values("Content-Security-Policy-Report-Only")
	if len(roCSPs) != 3 {
		t.Fatalf("expected 3 Report-Only CSP headers, got %d: %v", len(roCSPs), roCSPs)
	}
	for i, p := range roCSPs {
		if !strings.Contains(p, "report-to default") || !strings.Contains(p, "report-uri https://reports.example.com/v1") {
			t.Errorf("Report-Only CSP[%d] missing reporting directives: %q", i, p)
		}
	}

	// Static CSP & DisableTrustedTypes opt-outs.
	st := http.NewSecurityHeaders()
	st.SetStaticCSP(true)
	st.DisableTrustedTypes()
	stRec := httptest.NewRecorder()
	st.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if http.CSPNonce(r.Context()) != "" {
			t.Errorf("expected no nonce in static CSP mode, got %q", http.CSPNonce(r.Context()))
		}
		http.WriteNoContent(w, http.StatusNoContent)
	})).ServeHTTP(stRec, httptest.NewRequest(http.MethodGet, "/", nil))
	stCSP := stRec.Header().Get("Content-Security-Policy")
	if !strings.Contains(stCSP, "script-src 'self'") {
		t.Errorf("static CSP missing script-src 'self': %q", stCSP)
	}
	if strings.Contains(stCSP, "require-trusted-types-for") {
		t.Errorf("expected Trusted Types to be disabled: %q", stCSP)
	}
}

func TestFetchMetadataResourceAndFramingIsolation(t *testing.T) {
	ri := http.NewResourceIsolation()
	ri.AllowFramingPattern("/embed")
	ri.AddInsecureBypassPattern("/public")

	h := ri.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.WriteNoContent(w, http.StatusOK)
	}))

	cases := []struct {
		name     string
		method   string
		path     string
		site     string
		mode     string
		dest     string
		wantCode int
	}{
		{"no_fetch_metadata", http.MethodGet, "/data", "", "", "", http.StatusOK},
		{"same_origin_subresource", http.MethodGet, "/data", "same-origin", "no-cors", "script", http.StatusOK},
		{"same_origin_iframe", http.MethodGet, "/data", "same-origin", "navigate", "iframe", http.StatusOK},
		{"user_navigation_none", http.MethodGet, "/data", "none", "navigate", "document", http.StatusOK},
		{"same_site_subresource", http.MethodGet, "/data", "same-site", "no-cors", "image", http.StatusOK},
		{"same_site_iframe_blocked", http.MethodGet, "/data", "same-site", "navigate", "iframe", http.StatusForbidden},
		{"cross_site_top_level_nav", http.MethodGet, "/data", "cross-site", "navigate", "document", http.StatusOK},
		{"cross_site_head_nav", http.MethodHead, "/data", "cross-site", "navigate", "document", http.StatusOK},
		{"cross_site_get_subresource_blocked", http.MethodGet, "/data", "cross-site", "no-cors", "script", http.StatusForbidden},
		{"cross_site_get_fetch_blocked", http.MethodGet, "/data", "cross-site", "cors", "empty", http.StatusForbidden},
		{"cross_site_post_nav_blocked", http.MethodPost, "/data", "cross-site", "navigate", "document", http.StatusForbidden},
		{"cross_site_iframe_blocked", http.MethodGet, "/data", "cross-site", "navigate", "iframe", http.StatusForbidden},
		{"cross_site_object_blocked", http.MethodGet, "/data", "cross-site", "navigate", "object", http.StatusForbidden},
		{"cross_site_fencedframe_blocked", http.MethodGet, "/data", "cross-site", "navigate", "fencedframe", http.StatusForbidden},
		{"same_site_allowed_embed", http.MethodGet, "/embed", "same-site", "navigate", "iframe", http.StatusOK},
		{"public_bypass_cross_site", http.MethodGet, "/public", "cross-site", "no-cors", "image", http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "https://app.example.com"+tc.path, nil)
			if tc.site != "" {
				req.Header.Set("Sec-Fetch-Site", tc.site)
			}
			if tc.mode != "" {
				req.Header.Set("Sec-Fetch-Mode", tc.mode)
			}
			if tc.dest != "" {
				req.Header.Set("Sec-Fetch-Dest", tc.dest)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("got %d, want %d (body=%q)", rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}

	// Report-Only mode logs via callback without blocking.
	ro := http.NewResourceIsolation()
	ro.SetReportOnly(true)
	var seenErr error
	ro.SetOnViolation(func(_ *http.Request, err error) { seenErr = err })
	roRec := httptest.NewRecorder()
	roReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/secret", nil)
	roReq.Header.Set("Sec-Fetch-Site", "cross-site")
	roReq.Header.Set("Sec-Fetch-Mode", "no-cors")
	roReq.Header.Set("Sec-Fetch-Dest", "script")
	ro.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.WriteNoContent(w, http.StatusOK)
	})).ServeHTTP(roRec, roReq)
	if roRec.Code != http.StatusOK {
		t.Fatalf("Report-Only blocked request: %d", roRec.Code)
	}
	if !errors.Is(seenErr, http.ErrResourceIsolation) {
		t.Fatalf("expected ErrResourceIsolation callback, got %v", seenErr)
	}
}

func TestHostValidation(t *testing.T) {
	hv := http.NewHostValidation("example.com", "api.example.com:8443", "[::1]:8443")
	if err := hv.AddAllowedSubdomainSuffix(".trusted.example"); err != nil {
		t.Fatalf("AddAllowedSubdomainSuffix: %v", err)
	}
	if err := hv.AddAllowedSubdomainSuffix("no-leading-dot.example"); err == nil {
		t.Fatal("expected suffix without leading dot to fail")
	}

	h := hv.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.WriteNoContent(w, http.StatusOK)
	}))

	cases := []struct {
		name     string
		host     string
		dupHosts []string
		wantCode int
	}{
		{"exact_host", "example.com", nil, http.StatusOK},
		{"exact_host_case_insensitive", "EXAMPLE.COM", nil, http.StatusOK},
		{"exact_host_with_port", "example.com:443", nil, http.StatusOK},
		{"exact_host_port_match", "api.example.com:8443", nil, http.StatusOK},
		{"exact_host_port_wrong_port", "api.example.com:9999", nil, http.StatusMisdirectedRequest},
		{"ipv6_exact_port", "[::1]:8443", nil, http.StatusOK},
		{"subdomain_suffix_match", "sub.trusted.example", nil, http.StatusOK},
		{"subdomain_suffix_bare_rejected", "trusted.example", nil, http.StatusMisdirectedRequest},
		{"evil_host", "evil.example", nil, http.StatusMisdirectedRequest},
		{"userinfo_smuggling", "example.com:80@evil.com", nil, http.StatusBadRequest},
		{"whitespace_in_host", "example.com evil.com", nil, http.StatusBadRequest},
		{"empty_host", "", nil, http.StatusBadRequest},
		{"duplicate_host_header", "example.com", []string{"example.com", "evil.example"}, http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			req.Host = tc.host
			if tc.dupHosts != nil {
				req.Header["Host"] = tc.dupHosts
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("Host=%q: got %d, want %d", tc.host, rec.Code, tc.wantCode)
			}
		})
	}

	// Wired via NewServerWithOptions(WithAllowedHosts(...)).
	srv := http.NewServerWithOptions("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.WriteNoContent(w, http.StatusOK)
	}), http.WithAllowedHosts("app.example.com"))
	badRec := httptest.NewRecorder()
	badReq := httptest.NewRequest(http.MethodGet, "https://evil.example/", nil)
	srv.Unwrap().Handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("WithAllowedHosts: got %d, want 421", badRec.Code)
	}
}

func TestOriginScopedCookies(t *testing.T) {
	// Valid __Host- cookie succeeds and enforces Secure, HttpOnly, SameSite=Lax.
	rec := httptest.NewRecorder()
	err := http.SetOriginScopedCookie(rec, &http.Cookie{
		Name:  "__Host-session",
		Value: "tok123",
		Path:  "/",
	})
	if err != nil {
		t.Fatalf("SetOriginScopedCookie valid failed: %v", err)
	}
	sc := rec.Header().Get("Set-Cookie")
	for _, want := range []string{"__Host-session=tok123", "Path=/", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(sc, want) {
			t.Errorf("Set-Cookie %q missing %q", sc, want)
		}
	}
	if strings.Contains(sc, "Domain=") {
		t.Errorf("origin-scoped cookie must not set Domain: %q", sc)
	}

	// Escape hatch disables Secure while keeping HttpOnly, SameSite, and __Host- checks.
	t.Cleanup(func() {
		http.UnsafeDisableSecureCookiesForTesting(false)
	})
	http.UnsafeDisableSecureCookiesForTesting(true)
	testRec := httptest.NewRecorder()
	if err := http.SetOriginScopedCookie(testRec, &http.Cookie{
		Name:  "__Host-session",
		Value: "tok456",
		Path:  "/",
	}); err != nil {
		t.Fatalf("SetOriginScopedCookie with testing escape hatch failed: %v", err)
	}
	testSC := testRec.Header().Get("Set-Cookie")
	if strings.Contains(testSC, "Secure") {
		t.Errorf("expected Secure omitted when escape hatch enabled, got %q", testSC)
	}
	for _, want := range []string{"__Host-session=tok456", "Path=/", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(testSC, want) {
			t.Errorf("Set-Cookie %q missing %q", testSC, want)
		}
	}
	http.UnsafeDisableSecureCookiesForTesting(false)

	// Invalid cookies are rejected.
	badCookies := []*http.Cookie{
		nil,
		{Name: "session", Value: "a", Path: "/"},
		{Name: "__Host-", Value: "a", Path: "/"},
		{Name: "__Host-session", Value: "a", Path: "/", Domain: "example.com"},
		{Name: "__Host-session", Value: "a", Path: "/app"},
		{Name: "__Host-session", Value: "a", Path: ""},
	}
	for i, c := range badCookies {
		badRec := httptest.NewRecorder()
		if err := http.SetOriginScopedCookie(badRec, c); !errors.Is(err, http.ErrInvalidOriginScopedCookie) {
			t.Errorf("case %d: got %v, want ErrInvalidOriginScopedCookie", i, err)
		}
		if badRec.Header().Get("Set-Cookie") != "" {
			t.Errorf("case %d: unexpected Set-Cookie written", i)
		}
	}
}

func TestSecurityGuidelinesCompileTimeSafety(t *testing.T) {
	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "raw_string_SetAllowlistCSP",
			Src: `package p
import "github.com/empijei/garden/net/http"
func bad(s string) { http.NewSecurityHeaders().SetAllowlistCSP(s) }
`,
		},
		{
			Name: "raw_string_AddCSPPolicy",
			Src: `package p
import "github.com/empijei/garden/net/http"
func bad(s string) { http.NewSecurityHeaders().AddCSPPolicy(s) }
`,
		},
		{
			Name: "raw_string_SetTrustedTypesPolicies",
			Src: `package p
import "github.com/empijei/garden/net/http"
func bad(s string) { _ = http.NewSecurityHeaders().SetTrustedTypesPolicies(s) }
`,
		},
		{
			Name: "raw_string_NewHostValidation",
			Src: `package p
import "github.com/empijei/garden/net/http"
func bad(s string) { _ = http.NewHostValidation(s) }
`,
		},
		{
			Name: "raw_string_WithAllowedHosts",
			Src: `package p
import "github.com/empijei/garden/net/http"
func bad(s string) { _ = http.WithAllowedHosts(s) }
`,
		},
	})
}
