package url_test

import (
	"testing"

	"github.com/empijei/garden/internal/compiletest"
	"github.com/empijei/garden/net/url"
	"github.com/empijei/garden/net/url/legacyconversions"
	"github.com/empijei/garden/net/url/uncheckedconversions"
)

func TestParseAndSanitize(t *testing.T) {
	if got := url.FromConstant("https://example.com/ok").String(); got != "https://example.com/ok" {
		t.Fatalf("FromConstant = %q", got)
	}
	if _, err := url.ParseHTTPS("https://example.com/path?a=1"); err != nil {
		t.Fatalf("ParseHTTPS valid failed: %v", err)
	}
	for _, bad := range []string{
		"",
		"http://example.com",
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"https://example.com\r\nSet-Cookie: x=1",
		"https:///nohost",
	} {
		if _, err := url.ParseHTTPS(bad); err == nil {
			t.Errorf("ParseHTTPS(%q) unexpectedly succeeded", bad)
		}
	}

	if _, err := url.ParseHTTPOrHTTPS("http://example.com"); err != nil {
		t.Fatalf("ParseHTTPOrHTTPS http failed: %v", err)
	}
	if _, err := url.ParseHTTPOrHTTPS("javascript:alert(1)"); err == nil {
		t.Errorf("ParseHTTPOrHTTPS accepted javascript:")
	}

	if got, err := url.SanitizeRelativePath("/dashboard?tab=1"); err != nil || got.String() != "/dashboard?tab=1" {
		t.Fatalf("SanitizeRelativePath valid = %q, %v", got.String(), err)
	}
	for _, bad := range []string{
		"",
		"//evil.com",
		"/\\evil.com",
		"https://evil.com",
		"relative",
		"/ok\r\nInjected: 1",
	} {
		if _, err := url.SanitizeRelativePath(bad); err == nil {
			t.Errorf("SanitizeRelativePath(%q) unexpectedly succeeded", bad)
		}
	}

	u, err := url.WithPathSegments("https://example.com/users/", "alice", "profile")
	if err != nil {
		t.Fatalf("WithPathSegments valid failed: %v", err)
	}
	if got := u.String(); got != "https://example.com/users/alice/profile" {
		t.Fatalf("WithPathSegments = %q", got)
	}
	for _, badSeg := range []string{"", ".", "..", "a/b", "a\\b"} {
		if _, err := url.WithPathSegments("https://example.com/", badSeg); err == nil {
			t.Errorf("WithPathSegments accepted segment %q", badSeg)
		}
	}
	if _, err := url.WithPathSegments("http://insecure.example.com/", "profile"); err == nil {
		t.Errorf("WithPathSegments accepted http:// prefix")
	}

	res, err := url.ResourceWithPathSegments("https://cdn.example.com/js/", "app", "v1.js")
	if err != nil {
		t.Fatalf("ResourceWithPathSegments valid failed: %v", err)
	}
	if got := res.String(); got != "https://cdn.example.com/js/app/v1.js" {
		t.Fatalf("ResourceWithPathSegments = %q", got)
	}
	for _, badSeg := range []string{"", ".", "..", "a/b", "a\\b"} {
		if _, err := url.ResourceWithPathSegments("https://cdn.example.com/", badSeg); err == nil {
			t.Errorf("ResourceWithPathSegments accepted segment %q", badSeg)
		}
	}
	if _, err := url.ResourceWithPathSegments("http://insecure.example.com/", "a.js"); err == nil {
		t.Errorf("ResourceWithPathSegments accepted http:// prefix")
	}

	// Escape hatches work via internal/raw.
	if got := uncheckedconversions.TrustedURLFromStringKnownToSatisfyTypeContract("/u").String(); got != "/u" {
		t.Fatalf("unchecked TrustedURL = %q", got)
	}
	if got := uncheckedconversions.TrustedResourceURLFromStringKnownToSatisfyTypeContract("/r").String(); got != "/r" {
		t.Fatalf("unchecked TrustedResourceURL = %q", got)
	}
	if got := legacyconversions.RiskilyAssumeTrustedURL("/l").String(); got != "/l" {
		t.Fatalf("legacy TrustedURL = %q", got)
	}
	if got := legacyconversions.RiskilyAssumeTrustedResourceURL("/lr").String(); got != "/lr" {
		t.Fatalf("legacy TrustedResourceURL = %q", got)
	}
}

func TestFromConstantPanicsOnDangerousScheme(t *testing.T) {
	for _, bad := range []struct {
		name string
		fn   func()
	}{
		{"javascript", func() { _ = url.FromConstant("javascript:alert(1)") }},
		{"vbscript", func() { _ = url.FromConstant("vbscript:msgbox(1)") }},
		{"data_html", func() { _ = url.FromConstant("data:text/html,<b>x</b>") }},
		{"crlf", func() { _ = url.FromConstant("https://example.com/\r\nfoo") }},
		{"res_js", func() { _ = url.ResourceFromConstant("javascript:alert(1)") }},
	} {
		t.Run(bad.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("expected panic for %s", bad.name)
				}
			}()
			bad.fn()
		})
	}
}

func TestCompileTimeSafety(t *testing.T) {
	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "runtime_string_to_FromConstant",
			Src: `package p
import "github.com/empijei/garden/net/url"
func bad(s string) url.TrustedURL { return url.FromConstant(s) }
`,
		},
		{
			Name: "runtime_string_to_ResourceFromConstant",
			Src: `package p
import "github.com/empijei/garden/net/url"
func bad(s string) url.TrustedResourceURL { return url.ResourceFromConstant(s) }
`,
		},
		{
			Name: "url_not_assignable_to_resource_url",
			Src: `package p
import "github.com/empijei/garden/net/url"
func bad(u url.TrustedURL) url.TrustedResourceURL { return u }
`,
		},
		{
			Name: "resource_url_not_assignable_to_url",
			Src: `package p
import "github.com/empijei/garden/net/url"
func bad(u url.TrustedResourceURL) url.TrustedURL { return u }
`,
		},
		{
			Name: "struct_literal_forgery",
			Src: `package p
import "github.com/empijei/garden/net/url"
func bad() url.TrustedURL { return url.TrustedURL{s: "javascript:alert(1)"} }
`,
		},
	})
}
