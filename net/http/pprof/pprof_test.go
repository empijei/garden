package pprof_test

import (
	stdhttp "net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/empijei/garden/net/http/pprof"
)

func TestNoInitSideEffectsOnDefaultServeMux(t *testing.T) {
	rec := httptest.NewRecorder()
	stdhttp.DefaultServeMux.ServeHTTP(rec, httptest.NewRequest(stdhttp.MethodGet, "/debug/pprof/", nil))
	if rec.Code != stdhttp.StatusNotFound {
		t.Fatalf("expected DefaultServeMux to return 404 on /debug/pprof/, got %d", rec.Code)
	}

	defer func() {
		if recover() == nil {
			t.Fatal("expected Register(http.DefaultServeMux) to panic")
		}
	}()
	pprof.Register(stdhttp.DefaultServeMux)
}

func TestExplicitHandlerServesProfiles(t *testing.T) {
	mux := stdhttp.NewServeMux()
	pprof.Register(mux)

	for _, path := range []string{"/debug/pprof/", "/debug/pprof/cmdline", "/debug/pprof/heap?debug=1", "/debug/pprof/symbol"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(stdhttp.MethodGet, path, nil))
		if rec.Code != stdhttp.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, rec.Code)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("GET %s missing nosniff", path)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s missing no-store", path)
		}
	}

	// Non-GET rejected.
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, httptest.NewRequest(stdhttp.MethodPost, "/debug/pprof/cmdline", nil))
	if postRec.Code != stdhttp.StatusMethodNotAllowed {
		t.Errorf("POST cmdline = %d, want 405", postRec.Code)
	}

	// Excessive duration rejected.
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, httptest.NewRequest(stdhttp.MethodGet, "/debug/pprof/profile?seconds=9999", nil))
	if badRec.Code != stdhttp.StatusBadRequest || !strings.Contains(badRec.Body.String(), "maximum") {
		t.Errorf("excessive seconds = %d %q, want 400", badRec.Code, badRec.Body.String())
	}
}
