package http_test

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/empijei/garden/net"
	"github.com/empijei/garden/net/http"
	"github.com/empijei/garden/net/url"
)

func TestSafeRedirectsAndHeaderDisabling(t *testing.T) {
	// RedirectSameOrigin rejects external URLs and accepts relative paths.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	if err := http.RedirectSameOrigin(rec, req, "https://evil.com/phish", http.StatusFound); err == nil {
		t.Fatal("RedirectSameOrigin accepted external URL")
	}
	if err := http.RedirectSameOrigin(rec, req, "//evil.com", http.StatusFound); err == nil {
		t.Fatal("RedirectSameOrigin accepted scheme-relative URL")
	}
	if err := http.RedirectSameOrigin(rec, req, "/dashboard?tab=1", http.StatusFound); err != nil {
		t.Fatalf("RedirectSameOrigin valid failed: %v", err)
	}
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/dashboard?tab=1" {
		t.Fatalf("unexpected redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}

	// RedirectAllowlistedHost rejects unlisted hosts and userinfo smuggling.
	aRec := httptest.NewRecorder()
	if err := http.RedirectAllowlistedHost(aRec, req, "https://evil.com/x", []string{"app.example.com"}, http.StatusFound); err == nil {
		t.Fatal("RedirectAllowlistedHost accepted unlisted host")
	}
	if err := http.RedirectAllowlistedHost(aRec, req, "https://app.example.com@evil.com/x", []string{"app.example.com"}, http.StatusFound); err == nil {
		t.Fatal("RedirectAllowlistedHost accepted userinfo")
	}
	if err := http.RedirectAllowlistedHost(aRec, req, "https://app.example.com/ok", []string{"app.example.com"}, http.StatusFound); err != nil {
		t.Fatalf("RedirectAllowlistedHost valid failed: %v", err)
	}
	if aRec.Code != http.StatusFound {
		t.Fatalf("got %d, want 302", aRec.Code)
	}

	// SecurityHeaders individual header disable + Report-Only strips upgrade-insecure-requests.
	sec := http.NewSecurityHeaders()
	sec.DisableCOEP()
	sec.SetReportOnly(true)
	secRec := httptest.NewRecorder()
	sec.Apply(secRec)
	if secRec.Header().Get("Cross-Origin-Embedder-Policy-Report-Only") != "" {
		t.Fatal("expected disabled COEP header to be omitted")
	}
	if strings.Contains(secRec.Header().Get("Content-Security-Policy-Report-Only"), "upgrade-insecure-requests") {
		t.Fatal("expected upgrade-insecure-requests to be stripped in Report-Only CSP")
	}
}

func TestSafeDialerConcurrentRaceAndIPv6Ranges(t *testing.T) {
	blocked := net.DefaultBlockedPrefixes()
	for _, raw := range []string{"64:ff9b::127.0.0.1", "2002:7f00:0001::1", "2001:0000::1", "198.18.0.1", "240.0.0.1"} {
		if err := net.CheckRemoteIP(netip.MustParseAddr(raw), blocked, nil); err == nil {
			t.Errorf("expected %s to be blocked", raw)
		}
	}

	d := net.NewDialer()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			d.AllowPrefixes(netip.MustParsePrefix("203.0.113.1/32"))
			_ = d.SetTimeout(2 * time.Second)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_, _ = d.DialContext(context.Background(), "tcp", "127.0.0.1:1")
		}
	}()
	wg.Wait()
}

func FuzzURLParsers(f *testing.F) {
	f.Add("https://example.com/a")
	f.Add("javascript:alert(1)")
	f.Add("//evil.com")
	f.Fuzz(func(t *testing.T, s string) {
		if u, err := url.ParseHTTPS(s); err == nil {
			if !strings.HasPrefix(strings.ToLower(u.String()), "https://") {
				t.Fatalf("ParseHTTPS returned non-https URL: %q", u.String())
			}
		}
		if u, err := url.SanitizeRelativePath(s); err == nil {
			if !strings.HasPrefix(u.String(), "/") || strings.HasPrefix(u.String(), "//") {
				t.Fatalf("SanitizeRelativePath returned unsafe path: %q", u.String())
			}
		}
	})
}
