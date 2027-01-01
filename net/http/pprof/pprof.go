// Package pprof serves runtime/pprof and runtime/trace profiling data on an
// explicit non-default handler.
//
// Unlike stdlib net/http/pprof, importing this package has ZERO init() side
// effects and never registers routes on http.DefaultServeMux. Mount Handler()
// or Register(mux) on an internal/localhost or authenticated admin server.
package pprof

import (
	"bufio"
	"bytes"
	"fmt"
	"html"
	"io"
	stdhttp "net/http"
	"os"
	"runtime"
	rtpprof "runtime/pprof"
	"runtime/trace"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxProfileDuration caps CPU profile and execution trace durations.
	MaxProfileDuration = 60 * time.Second
	defaultProfileSecs = 30
	defaultTraceSecs   = 1
)

// Handler returns an http.Handler serving /debug/pprof/ endpoints strictly for
// GET and HEAD requests (plus bounded POST on /debug/pprof/symbol for go tool
// pprof compatibility) with X-Content-Type-Options: nosniff and
// Cache-Control: no-store.
func Handler() stdhttp.Handler {
	mux := stdhttp.NewServeMux()
	registerRoutes(mux)
	return stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		allowPost := r.URL.Path == "/debug/pprof/symbol"
		if r.Method != stdhttp.MethodGet && r.Method != stdhttp.MethodHead && !(allowPost && r.Method == stdhttp.MethodPost) {
			stdhttp.Error(w, "method not allowed", stdhttp.StatusMethodNotAllowed)
			return
		}
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// Register mounts the pprof handlers on mux. It panics if mux is nil or is
// stdlib http.DefaultServeMux to prevent accidental public exposure.
func Register(mux *stdhttp.ServeMux) {
	if mux == nil {
		panic("garden/net/http/pprof: nil ServeMux")
	}
	if mux == stdhttp.DefaultServeMux {
		panic("garden/net/http/pprof: refusing to register on http.DefaultServeMux")
	}
	h := Handler()
	mux.Handle("/debug/pprof/", h)
	mux.Handle("/debug/pprof/cmdline", h)
	mux.Handle("/debug/pprof/profile", h)
	mux.Handle("/debug/pprof/symbol", h)
	mux.Handle("/debug/pprof/trace", h)
}

func registerRoutes(mux *stdhttp.ServeMux) {
	mux.HandleFunc("/debug/pprof/", indexHandler)
	mux.HandleFunc("/debug/pprof/cmdline", cmdlineHandler)
	mux.HandleFunc("/debug/pprof/profile", profileHandler)
	mux.HandleFunc("/debug/pprof/symbol", symbolHandler)
	mux.HandleFunc("/debug/pprof/trace", traceHandler)
}

func parseDurationParam(r *stdhttp.Request, defaultSecs int) (time.Duration, error) {
	raw := r.FormValue("seconds")
	if raw == "" {
		return time.Duration(defaultSecs) * time.Second, nil
	}
	secs, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || secs <= 0 {
		return 0, fmt.Errorf("invalid seconds parameter %q", raw)
	}
	d := time.Duration(secs) * time.Second
	if d > MaxProfileDuration {
		return 0, fmt.Errorf("seconds exceeds maximum (%s)", MaxProfileDuration)
	}
	return d, nil
}

func indexHandler(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	if name, ok := strings.CutPrefix(r.URL.Path, "/debug/pprof/"); ok && name != "" {
		serveNamedProfile(w, r, name)
		return
	}
	profiles := rtpprof.Profiles()
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].Name() < profiles[j].Name() })

	var b strings.Builder
	b.WriteString("<!doctype html><html><head><title>pprof</title></head><body><h1>Profiles</h1><table>\n")
	for _, p := range profiles {
		esc := html.EscapeString(p.Name())
		fmt.Fprintf(&b, "<tr><td align=right>%d</td><td><a href=\"%s?debug=1\">%s</a></td></tr>\n", p.Count(), esc, esc)
	}
	b.WriteString("<tr><td></td><td><a href=\"cmdline\">cmdline</a></td></tr>\n")
	b.WriteString("<tr><td></td><td><a href=\"profile\">profile</a></td></tr>\n")
	b.WriteString("<tr><td></td><td><a href=\"symbol\">symbol</a></td></tr>\n")
	b.WriteString("<tr><td></td><td><a href=\"trace\">trace</a></td></tr>\n")
	b.WriteString("</table></body></html>\n")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(stdhttp.StatusOK)
	_, _ = io.WriteString(w, b.String())
}

func sanitizeFilename(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "profile"
	}
	return b.String()
}

func serveNamedProfile(w stdhttp.ResponseWriter, r *stdhttp.Request, name string) {
	p := rtpprof.Lookup(name)
	if p == nil {
		stdhttp.Error(w, "unknown profile", stdhttp.StatusNotFound)
		return
	}
	debug, _ := strconv.Atoi(r.FormValue("debug"))
	gc, _ := strconv.Atoi(r.FormValue("gc"))
	if name == "heap" && gc > 0 {
		runtime.GC()
	}
	if debug != 0 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, sanitizeFilename(name)))
	}
	w.WriteHeader(stdhttp.StatusOK)
	_ = p.WriteTo(w, debug)
}

func cmdlineHandler(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(stdhttp.StatusOK)
	_, _ = io.WriteString(w, strings.Join(os.Args, "\x00"))
}

func profileHandler(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	d, err := parseDurationParam(r, defaultProfileSecs)
	if err != nil {
		stdhttp.Error(w, err.Error(), stdhttp.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="profile"`)
	if err := rtpprof.StartCPUProfile(w); err != nil {
		w.Header().Del("Content-Disposition")
		stdhttp.Error(w, "could not enable CPU profiling: "+err.Error(), stdhttp.StatusInternalServerError)
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-r.Context().Done():
	}
	rtpprof.StopCPUProfile()
}

func symbolHandler(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	var b bytes.Buffer
	fmt.Fprintf(&b, "num_symbols: 1\n")
	var src io.Reader = strings.NewReader(r.URL.RawQuery)
	if r.Method == stdhttp.MethodPost && r.Body != nil {
		src = stdhttp.MaxBytesReader(w, r.Body, 1<<20)
	}
	sc := bufio.NewScanner(src)
	sc.Split(bufio.ScanWords)
	for sc.Scan() {
		for _, tok := range strings.Split(sc.Text(), "+") {
			pc, err := strconv.ParseUint(tok, 0, 64)
			if err != nil || pc == 0 {
				continue
			}
			if fn := runtime.FuncForPC(uintptr(pc)); fn != nil {
				fmt.Fprintf(&b, "%#x %s\n", pc, fn.Name())
			}
		}
	}
	w.WriteHeader(stdhttp.StatusOK)
	_, _ = w.Write(b.Bytes())
}

func traceHandler(w stdhttp.ResponseWriter, r *stdhttp.Request) {
	d, err := parseDurationParam(r, defaultTraceSecs)
	if err != nil {
		stdhttp.Error(w, err.Error(), stdhttp.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="trace"`)
	if err := trace.Start(w); err != nil {
		w.Header().Del("Content-Disposition")
		stdhttp.Error(w, "could not enable tracing: "+err.Error(), stdhttp.StatusInternalServerError)
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-r.Context().Done():
	}
	trace.Stop()
}
