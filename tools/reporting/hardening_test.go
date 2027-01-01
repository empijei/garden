package reporting_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/empijei/garden/tools/reporting"
)

func TestCOOPCOEPFieldsAndRateLimiter(t *testing.T) {
	sink := reporting.NewMemorySink(10)
	h := reporting.NewHandler(reporting.Config{
		Sink:        sink,
		RateLimiter: reporting.NewIPRateLimiter(2, time.Minute),
	})

	payload := `[{"type":"coop","age":5,"url":"https://app.example.com/","body":{"type":"navigation-from-response","sourceFile":"https://app.example.com/a.js","previousResponseURL":"https://a.example","nextResponseURL":"https://b.example","featureId":"camera"}}]`
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/security", strings.NewReader(payload))
		req.RemoteAddr = "203.0.113.10:12345"
		req.Header.Set("Content-Type", "application/reports+json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("request %d = %d, want 204", i, rec.Code)
		}
	}

	// 3rd request from same IP must be rate-limited (429).
	req3 := httptest.NewRequest(http.MethodPost, "/v1/security", strings.NewReader(payload))
	req3.RemoteAddr = "203.0.113.10:54321"
	req3.Header.Set("Content-Type", "application/reports+json")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd request = %d, want 429", rec3.Code)
	}

	reps := sink.Reports()
	if len(reps) != 2 || reps[0].BodyType != "navigation-from-response" || reps[0].FeatureID != "camera" {
		t.Fatalf("unexpected parsed reports: %+v", reps)
	}
}
