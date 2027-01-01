package httputil_test

import (
	"net/http/httptest"
	stdurl "net/url"
	"testing"

	"github.com/empijei/garden/net/http"
	"github.com/empijei/garden/net/http/httputil"
)

func TestReverseProxyBlocksSSRFAndSupportsErrorHandler(t *testing.T) {
	target, _ := stdurl.Parse("http://169.254.169.254")
	var gotErr error
	proxy := httputil.NewReverseProxy(func(r *httputil.ProxyRequest) {
		r.SetURL(target)
	})
	proxy.SetErrorHandler(func(w http.ResponseWriter, _ *http.Request, err error) {
		gotErr = err
		http.Error(w, "blocked", http.StatusBadGateway)
	})

	rec := httptest.NewRecorder()
	proxy.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusBadGateway || gotErr == nil {
		t.Fatalf("expected 502 + SSRF error, got %d, %v", rec.Code, gotErr)
	}
}
