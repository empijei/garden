package reporting_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/empijei/garden/tools/reporting"
)

func TestReportingAPIv1AndSummary(t *testing.T) {
	mem := reporting.NewMemorySink(100)
	h := reporting.NewHandler(reporting.Config{
		Sink:           mem,
		AllowedOrigins: []string{"https://app.example.com"},
	})

	payload := `[
		{
			"type": "csp-violation",
			"age": 10,
			"url": "https://app.example.com/home",
			"user_agent": "Mozilla/5.0",
			"body": {
				"effectiveDirective": "script-src",
				"blockedURL": "https://cdn.evil.example/a.js",
				"disposition": "report",
				"statusCode": 200,
				"sample": "alert(1)\r\n\u001b[31m"
			}
		},
		{
			"type": "csp-violation",
			"url": "https://app.example.com/about",
			"body": {
				"effectiveDirective": "script-src",
				"blockedURL": "https://cdn.evil.example/b.js",
				"disposition": "report"
			}
		},
		{
			"type": "coep",
			"url": "https://app.example.com/home",
			"body": {
				"blockedURL": "https://thirdparty.example/img.png",
				"disposition": "reporting"
			}
		}
	]`

	req := httptest.NewRequest(http.MethodPost, "/reports", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/reports+json")
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Errorf("missing CORS header for allowed origin")
	}

	reports := mem.Reports()
	if len(reports) != 3 {
		t.Fatalf("got %d reports, want 3", len(reports))
	}
	if strings.Contains(reports[0].Sample, "\r") || strings.Contains(reports[0].Sample, "\n") || strings.Contains(reports[0].Sample, "\x1b") {
		t.Fatalf("control chars not scrubbed from sample: %q", reports[0].Sample)
	}

	sum := mem.Summary()
	if len(sum) != 2 || sum[0].Count != 2 || sum[0].BlockedOrigin != "https://cdn.evil.example" {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestLegacyCSPAndHardening(t *testing.T) {
	var logBuf bytes.Buffer
	sink := reporting.NewSlogSink(slog.New(slog.NewJSONHandler(&logBuf, nil)))
	h := reporting.NewHandler(reporting.Config{
		Sink:         sink,
		MaxBodyBytes: 512,
	})

	legacy := `{"csp-report":{"document-uri":"https://app.example.com","effective-directive":"img-src","blocked-uri":"https://img.example/x.png","disposition":"report"}}`
	req := httptest.NewRequest(http.MethodPost, "/csp", strings.NewReader(legacy))
	req.Header.Set("Content-Type", "application/csp-report")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("legacy CSP status = %d, want 204", rec.Code)
	}
	if !strings.Contains(logBuf.String(), "csp-violation") {
		t.Fatalf("expected structured slog output, got %q", logBuf.String())
	}

	// Non-POST rejected.
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/csp", nil))
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET status = %d, want 405", getRec.Code)
	}

	// Wrong Content-Type rejected.
	badCT := httptest.NewRequest(http.MethodPost, "/csp", strings.NewReader(legacy))
	badCT.Header.Set("Content-Type", "text/plain")
	badCTRec := httptest.NewRecorder()
	h.ServeHTTP(badCTRec, badCT)
	if badCTRec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain status = %d, want 415", badCTRec.Code)
	}

	// Oversized payload rejected.
	big := httptest.NewRequest(http.MethodPost, "/csp", strings.NewReader(strings.Repeat("x", 1024)))
	big.Header.Set("Content-Type", "application/csp-report")
	bigRec := httptest.NewRecorder()
	h.ServeHTTP(bigRec, big)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized status = %d, want 413", bigRec.Code)
	}
}
