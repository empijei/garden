package http_test

import (
	"bytes"
	"context"
	"errors"
	stdtmpl "html/template"
	"net/http/httptest"
	stdos "os"
	"strings"
	"testing"
	"time"

	gardentls "github.com/empijei/garden/crypto/tls"
	"github.com/empijei/garden/html/template"
	"github.com/empijei/garden/internal/compiletest"
	"github.com/empijei/garden/net/http"
	"github.com/empijei/garden/net/url"
	gardenos "github.com/empijei/garden/os"
)

func TestSafeWriteHelpersAndSecurityHeaders(t *testing.T) {
	sec := http.NewSecurityHeaders()
	h := sec.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/html":
			_ = http.WriteHTML(w, http.StatusOK, template.HTMLFromConstant("<h1>hi</h1>"))
		case "/json":
			_ = http.WriteJSON(w, http.StatusOK, map[string]string{"ok": "true"})
		case "/text":
			_ = http.WriteText(w, http.StatusOK, "plain")
		case "/cookie":
			_ = http.SetSecureCookie(w, &http.Cookie{Name: "sid", Value: "abc"})
			http.WriteNoContent(w, http.StatusNoContent)
		}
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/html", nil))
	for _, hdr := range []string{
		"Content-Security-Policy",
		"Cross-Origin-Opener-Policy",
		"Cross-Origin-Embedder-Policy",
		"Cross-Origin-Resource-Policy",
		"Strict-Transport-Security",
		"X-Content-Type-Options",
		"X-Frame-Options",
		"Referrer-Policy",
		"Permissions-Policy",
	} {
		if got := rec.Header().Get(hdr); got == "" {
			t.Errorf("missing default security header %s", hdr)
		}
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}

	// Report-Only mode with Reporting-Endpoints.
	ro := http.NewSecurityHeaders()
	ro.SetReportOnly(true)
	if err := ro.SetReportingEndpoint("default", url.FromConstant("https://reports.example.com/v1")); err != nil {
		t.Fatalf("SetReportingEndpoint: %v", err)
	}
	roRec := httptest.NewRecorder()
	ro.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.WriteNoContent(w, http.StatusNoContent)
	})).ServeHTTP(roRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if roRec.Header().Get("Content-Security-Policy-Report-Only") == "" {
		t.Error("expected Content-Security-Policy-Report-Only")
	}
	if roRec.Header().Get("Content-Security-Policy") != "" {
		t.Error("did not expect enforcing CSP header in report-only mode")
	}
	if roRec.Header().Get("Cross-Origin-Opener-Policy-Report-Only") == "" {
		t.Error("expected Cross-Origin-Opener-Policy-Report-Only")
	}
	if roRec.Header().Get("Cross-Origin-Embedder-Policy-Report-Only") == "" {
		t.Error("expected Cross-Origin-Embedder-Policy-Report-Only")
	}
	if got := roRec.Header().Get("Reporting-Endpoints"); !strings.Contains(got, `default="https://reports.example.com/v1"`) {
		t.Errorf("Reporting-Endpoints = %q", got)
	}

	// Bypass pattern.
	sec.AddInsecureBypassPattern("/public")
	bpRec := httptest.NewRecorder()
	h.ServeHTTP(bpRec, httptest.NewRequest(http.MethodGet, "/public", nil))
	if bpRec.Header().Get("Content-Security-Policy") != "" {
		t.Error("expected bypassed route to skip CSP")
	}

	// Secure cookie enforcement.
	cRec := httptest.NewRecorder()
	h.ServeHTTP(cRec, httptest.NewRequest(http.MethodGet, "/cookie", nil))
	sc := cRec.Header().Get("Set-Cookie")
	if !strings.Contains(sc, "HttpOnly") || !strings.Contains(sc, "Secure") || !strings.Contains(sc, "SameSite=Lax") {
		t.Errorf("cookie missing hardening flags: %q", sc)
	}
}

func TestProtectHandlerBlocksCrossOriginCSRF(t *testing.T) {
	h := http.ProtectHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.WriteNoContent(w, http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "https://example.com/action", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site POST, got %d", rec.Code)
	}
}

func TestClientSSRFAndServerValidation(t *testing.T) {
	c := http.NewClient()
	if err := c.SetTimeout(0); err == nil {
		t.Fatal("expected non-positive client timeout to fail")
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url.FromConstant("http://169.254.169.254/latest/meta-data/"), nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	if _, err := c.Do(req); err == nil {
		t.Fatal("expected SSRF request to metadata endpoint to fail")
	}

	srv := http.NewServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	if err := srv.SetReadTimeout(0); err == nil {
		t.Fatal("expected SetReadTimeout(0) to fail")
	}
	if err := srv.SetWriteTimeout(0); err == nil {
		t.Fatal("expected SetWriteTimeout(0) to fail")
	}
	if err := srv.SetTLSConfig(gardentls.NewConfig()); err != nil {
		t.Fatalf("SetTLSConfig with garden/crypto/tls.Config failed: %v", err)
	}
}

func TestWriteBytesStreamDownloadAndAPIServer(t *testing.T) {
	rec := httptest.NewRecorder()
	if err := http.WriteBytes(rec, http.StatusOK, "text/csv; charset=utf-8", []byte("a,b\n1,2\n")); err != nil {
		t.Fatalf("WriteBytes: %v", err)
	}
	if rec.Header().Get("Content-Type") != "text/csv; charset=utf-8" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("WriteBytes headers = %v", rec.Header())
	}
	// Active types must be rejected.
	for _, badCT := range []string{"text/html", "image/svg+xml", "application/javascript"} {
		badRec := httptest.NewRecorder()
		var err error
		switch badCT {
		case "text/html":
			err = http.WriteBytes(badRec, http.StatusOK, "text/html", []byte("<b>no</b>"))
		case "image/svg+xml":
			_, err = http.Stream(badRec, http.StatusOK, "image/svg+xml", strings.NewReader("<svg/>"))
		case "application/javascript":
			err = http.WriteBytes(badRec, http.StatusOK, "application/javascript", []byte("alert(1)"))
		}
		if !errors.Is(err, http.ErrDisallowedMediaType) {
			t.Errorf("expected ErrDisallowedMediaType for %s, got %v", badCT, err)
		}
	}

	sRec := httptest.NewRecorder()
	n, err := http.Stream(sRec, http.StatusOK, "text/event-stream", strings.NewReader("data: hi\n\n"))
	if err != nil || n != 10 {
		t.Fatalf("Stream = %d, %v", n, err)
	}

	dRec := httptest.NewRecorder()
	_, err = http.WriteDownload(dRec, "../../evil\";\r\nreport.pdf", strings.NewReader("pdfdata"))
	if err != nil {
		t.Fatalf("WriteDownload: %v", err)
	}
	cd := dRec.Header().Get("Content-Disposition")
	if cd != `attachment; filename="evilreport.pdf"` {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	if dRec.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("Content-Type = %q", dRec.Header().Get("Content-Type"))
	}

	// NewAPIServer omits CSP/CSRF blocking while preserving nosniff.
	apiSrv := http.NewAPIServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.WriteNoContent(w, http.StatusOK)
	}))
	apiRec := httptest.NewRecorder()
	apiReq := httptest.NewRequest(http.MethodPost, "https://api.example.com/v1", nil)
	apiReq.Header.Set("Sec-Fetch-Site", "cross-site")
	apiSrv.Unwrap().Handler.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusOK {
		t.Fatalf("NewAPIServer blocked cross-site request: %d", apiRec.Code)
	}
	if apiRec.Header().Get("Content-Security-Policy") != "" {
		t.Fatalf("NewAPIServer unexpectedly set CSP: %q", apiRec.Header().Get("Content-Security-Policy"))
	}
	if apiRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("NewAPIServer missing nosniff")
	}
}

func TestReportOnlyServer(t *testing.T) {
	srv := http.NewReportOnlyServer("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.WriteNoContent(w, http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "https://example.com/submit", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Mode", "no-cors")
	req.Header.Set("Sec-Fetch-Dest", "script")
	rec := httptest.NewRecorder()
	srv.Unwrap().Handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("NewReportOnlyServer blocked cross-site request: got %d, want 200", rec.Code)
	}
	for _, want := range []string{
		"Content-Security-Policy-Report-Only",
		"Cross-Origin-Opener-Policy-Report-Only",
		"Cross-Origin-Embedder-Policy-Report-Only",
	} {
		if rec.Header().Get(want) == "" {
			t.Errorf("NewReportOnlyServer missing header %s", want)
		}
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("NewReportOnlyServer missing X-Content-Type-Options: nosniff")
	}
	for _, forbid := range []string{
		"Content-Security-Policy",
		"Strict-Transport-Security",
		"X-Frame-Options",
		"Cross-Origin-Resource-Policy",
		"Referrer-Policy",
		"Permissions-Policy",
	} {
		if got := rec.Header().Get(forbid); got != "" {
			t.Errorf("NewReportOnlyServer unexpectedly set enforcing header %s=%q", forbid, got)
		}
	}
}

func TestUnsafeDisableSecureCookiesForTesting(t *testing.T) {
	t.Cleanup(func() {
		http.UnsafeDisableSecureCookiesForTesting(false)
	})

	// Default enforces Secure.
	defRec := httptest.NewRecorder()
	if err := http.SetSecureCookie(defRec, &http.Cookie{Name: "sid", Value: "1"}); err != nil {
		t.Fatalf("SetSecureCookie default: %v", err)
	}
	defSC := defRec.Header().Get("Set-Cookie")
	if !strings.Contains(defSC, "Secure") || !strings.Contains(defSC, "HttpOnly") || !strings.Contains(defSC, "SameSite=Lax") {
		t.Fatalf("expected Secure, HttpOnly, SameSite=Lax by default, got %q", defSC)
	}

	// Escape hatch disables Secure while keeping HttpOnly and SameSite.
	http.UnsafeDisableSecureCookiesForTesting(true)
	testRec := httptest.NewRecorder()
	if err := http.SetSecureCookie(testRec, &http.Cookie{Name: "sid", Value: "2"}); err != nil {
		t.Fatalf("SetSecureCookie testing: %v", err)
	}
	testSC := testRec.Header().Get("Set-Cookie")
	if strings.Contains(testSC, "Secure") {
		t.Fatalf("expected Secure omitted when escape hatch enabled, got %q", testSC)
	}
	if !strings.Contains(testSC, "HttpOnly") || !strings.Contains(testSC, "SameSite=Lax") {
		t.Fatalf("expected HttpOnly and SameSite=Lax preserved, got %q", testSC)
	}
}

func TestWriteTemplateAndNamedTemplate(t *testing.T) {
	tmpl, err := template.New("page").Parse(template.TemplateFromConstant(`{{define "greet"}}<p>Hi {{.Name}}</p>{{end}}<main>{{.Body}}</main>`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	rec := httptest.NewRecorder()
	if err := http.WriteTemplate(rec, http.StatusOK, tmpl, struct{ Body string }{Body: "<script>alert(1)</script>"}); err != nil {
		t.Fatalf("WriteTemplate: %v", err)
	}
	if rec.Header().Get("Content-Type") != "text/html; charset=utf-8" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected headers: %v", rec.Header())
	}
	if strings.Contains(rec.Body.String(), "<script>") {
		t.Fatalf("XSS payload was not escaped: %s", rec.Body.String())
	}

	namedRec := httptest.NewRecorder()
	if err := http.WriteNamedTemplate(namedRec, http.StatusCreated, tmpl, "greet", struct{ Name string }{Name: "Gopher"}); err != nil {
		t.Fatalf("WriteNamedTemplate: %v", err)
	}
	if namedRec.Code != http.StatusCreated || namedRec.Body.String() != "<p>Hi Gopher</p>" {
		t.Fatalf("WriteNamedTemplate = %d %q", namedRec.Code, namedRec.Body.String())
	}

	// Nil template and smuggled stdlib escape types return errors without writing headers/body.
	nilRec := httptest.NewRecorder()
	if err := http.WriteTemplate(nilRec, http.StatusOK, nil, nil); !errors.Is(err, template.ErrNilTemplate) {
		t.Fatalf("WriteTemplate(nil) = %v, want ErrNilTemplate", err)
	}
	if nilRec.Body.Len() != 0 {
		t.Fatalf("expected empty body on nil template error")
	}
	smugRec := httptest.NewRecorder()
	if err := http.WriteTemplate(smugRec, http.StatusOK, tmpl, map[string]any{"Body": stdtmpl.HTML("<b>no</b>")}); err == nil {
		t.Fatal("expected smuggled html/template.HTML to fail")
	}
	if smugRec.Body.Len() != 0 || smugRec.Header().Get("Content-Type") != "" {
		t.Fatalf("expected no headers/body written on render error, got %v %q", smugRec.Header(), smugRec.Body.String())
	}
}

func TestServeSafeFile(t *testing.T) {
	root, cleanup, err := gardenos.OpenTempRoot("garden-safe-file-*")
	if err != nil {
		t.Fatalf("OpenTempRoot: %v", err)
	}
	defer cleanup()

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'}
	wavBytes := []byte("RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00")
	if err := root.WriteFile("ok.png", pngBytes, 0); err != nil {
		t.Fatalf("write ok.png: %v", err)
	}
	if err := root.WriteFile("sound.wav", wavBytes, 0); err != nil {
		t.Fatalf("write sound.wav: %v", err)
	}
	if err := root.WriteFile("page.html", []byte("<html>hi</html>"), 0); err != nil {
		t.Fatalf("write page.html: %v", err)
	}
	if err := root.WriteFile("xss.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>`), 0); err != nil {
		t.Fatalf("write xss.svg: %v", err)
	}
	if err := root.WriteFile("app.js", []byte("alert(1)"), 0); err != nil {
		t.Fatalf("write app.js: %v", err)
	}
	if err := root.WriteFile("note.txt", []byte("hello"), 0); err != nil {
		t.Fatalf("write note.txt: %v", err)
	}
	if err := root.WriteFile("evil.png", []byte("<html><script>alert(1)</script></html>"), 0); err != nil {
		t.Fatalf("write evil.png: %v", err)
	}
	if err := root.WriteFile("fake.png", []byte("%PDF-1.7\n1 0 obj"), 0); err != nil {
		t.Fatalf("write fake.png: %v", err)
	}

	// Valid PNG succeeds with Range support.
	req := httptest.NewRequest(http.MethodGet, "/ok.png", nil)
	req.Header.Set("Range", "bytes=0-7")
	rec := httptest.NewRecorder()
	if err := http.ServeSafeFileFromRoot(rec, req, root, "ok.png"); err != nil {
		t.Fatalf("ServeSafeFileFromRoot(ok.png): %v", err)
	}
	if rec.Code != 206 || rec.Header().Get("Content-Type") != "image/png" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected ok.png response: %d %v", rec.Code, rec.Header())
	}
	if rec.Body.Len() != 8 {
		t.Fatalf("expected 8-byte range body, got %d", rec.Body.Len())
	}

	// Valid WAV audio succeeds.
	wavRec := httptest.NewRecorder()
	if err := http.ServeSafeFileFromRoot(wavRec, httptest.NewRequest(http.MethodGet, "/sound.wav", nil), root, "sound.wav"); err != nil {
		t.Fatalf("ServeSafeFileFromRoot(sound.wav): %v", err)
	}
	if wavRec.Code != http.StatusOK || !strings.HasPrefix(wavRec.Header().Get("Content-Type"), "audio/") {
		t.Fatalf("unexpected sound.wav response: %d %v", wavRec.Code, wavRec.Header())
	}

	// Dangerous or disguised files are rejected before writing anything.
	for _, bad := range []string{"page.html", "xss.svg", "app.js", "note.txt", "evil.png", "fake.png"} {
		badRec := httptest.NewRecorder()
		err := http.ServeSafeFileFromRoot(badRec, httptest.NewRequest(http.MethodGet, "/"+bad, nil), root, bad)
		if !errors.Is(err, http.ErrDisallowedMediaType) {
			t.Errorf("ServeSafeFileFromRoot(%s) = %v, want ErrDisallowedMediaType", bad, err)
		}
		if badRec.Body.Len() != 0 || badRec.Header().Get("Content-Type") != "" {
			t.Errorf("ServeSafeFileFromRoot(%s) wrote response despite error: %v %q", bad, badRec.Header(), badRec.Body.String())
		}
	}

	// Ensure traversal via ServeSafeFileFromRoot is rejected by os.Root.
	if err := http.ServeSafeFileFromRoot(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), root, "../../etc/passwd"); err == nil {
		t.Error("expected traversal in ServeSafeFileFromRoot to fail")
	}

	// Smoke-test ServeSafeFile with a TrustedPath (negative compile test checks raw string rejection).
	if _, err := stdos.Stat("/dev/null"); err == nil {
		err = http.ServeSafeFile(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), gardenos.PathFromConstant("/dev/null"))
		if !errors.Is(err, http.ErrDisallowedMediaType) {
			t.Fatalf("ServeSafeFile(/dev/null) = %v, want ErrDisallowedMediaType", err)
		}
	}
}

func TestServeContentHardened(t *testing.T) {
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'}
	okRec := httptest.NewRecorder()
	if err := http.ServeContent(okRec, httptest.NewRequest(http.MethodGet, "/img.png", nil), "img.png", time.Time{}, bytes.NewReader(pngBytes)); err != nil {
		t.Fatalf("ServeContent(png): %v", err)
	}
	if okRec.Code != http.StatusOK || okRec.Header().Get("Content-Type") != "image/png" || okRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("unexpected ServeContent(png) response: %d %v", okRec.Code, okRec.Header())
	}
	if !bytes.Equal(okRec.Body.Bytes(), pngBytes) {
		t.Fatalf("ServeContent(png) body mismatch")
	}

	if err := http.ServeContent(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), "img.png", time.Time{}, nil); err == nil {
		t.Fatal("expected ServeContent(nil) to fail")
	}

	badCases := []struct {
		name string
		data []byte
	}{
		{"page.html", []byte("<html>hi</html>")},
		{"xss.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>`)},
		{"app.js", []byte("alert(1)")},
		{"evil.png", []byte("<html><script>alert(1)</script></html>")},
	}
	for _, tc := range badCases {
		rec := httptest.NewRecorder()
		err := http.ServeContent(rec, httptest.NewRequest(http.MethodGet, "/"+tc.name, nil), tc.name, time.Time{}, bytes.NewReader(tc.data))
		if !errors.Is(err, http.ErrDisallowedMediaType) {
			t.Errorf("ServeContent(%s) = %v, want ErrDisallowedMediaType", tc.name, err)
		}
		if rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
			t.Errorf("ServeContent(%s) wrote response despite error: %v %q", tc.name, rec.Header(), rec.Body.String())
		}
	}
}

func TestCompileTimeSafety(t *testing.T) {
	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "raw_string_WriteHTML",
			Src: `package p
import "github.com/empijei/garden/net/http"
func bad(w http.ResponseWriter, s string) { _ = http.WriteHTML(w, 200, s) }
`,
		},
		{
			Name: "raw_string_ServeSafeFile",
			Src: `package p
import "github.com/empijei/garden/net/http"
func bad(w http.ResponseWriter, r *http.Request, s string) { _ = http.ServeSafeFile(w, r, s) }
`,
		},
		{
			Name: "html_not_allowed_in_Redirect",
			Src: `package p
import (
	"github.com/empijei/garden/html/template"
	"github.com/empijei/garden/net/http"
)
func bad(w http.ResponseWriter, r *http.Request, h template.TrustedHTML) { http.Redirect(w, r, h, 302) }
`,
		},
		{
			Name: "raw_string_NewRequestWithContext",
			Src: `package p
import (
	"context"
	"github.com/empijei/garden/net/http"
)
func bad(s string) { _, _ = http.NewRequestWithContext(context.Background(), "GET", s, nil) }
`,
		},
		{
			Name: "DefaultServeMux_removed",
			Src: `package p
import "github.com/empijei/garden/net/http"
var _ = http.DefaultServeMux
`,
		},
	})
}
