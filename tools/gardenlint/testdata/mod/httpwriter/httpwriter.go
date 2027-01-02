package httpwriter

import (
	"io"
	"strings"
	"time"

	"github.com/empijei/garden/fmt"
	"github.com/empijei/garden/html/template"
	"github.com/empijei/garden/net/http"
	"github.com/empijei/garden/net/url"
	"github.com/empijei/garden/os"
)

type wrappedWriter struct {
	http.ResponseWriter
}

type customWriter interface {
	Write([]byte) (int, error)
}

type writerHolder struct {
	w io.Writer
}

func takeCustom(cw customWriter) { _ = cw }

func returnAsWriter(w http.ResponseWriter) io.Writer {
	return w // want `returning http.ResponseWriter as io.Writer is banned`
}

func BadWrites(w http.ResponseWriter, ww wrappedWriter) {
	_, _ = w.Write([]byte("raw"))                  // want `direct Write call on http.ResponseWriter is banned`
	_, _ = ww.Write([]byte("raw"))                 // want `direct Write call on http.ResponseWriter is banned`
	fn := w.Write                                  // want `direct Write call on http.ResponseWriter is banned`
	_ = fn
	_, _ = io.WriteString(w, "raw")                // want `passing http.ResponseWriter to io.WriteString as io.Writer is banned`
	_, _ = fmt.Fprintf(w, "hi %s", "x")            // want `passing http.ResponseWriter to fmt.Fprintf as io.Writer is banned`
	_, _ = io.Copy(w, strings.NewReader("raw"))    // want `passing http.ResponseWriter to io.Copy as io.Writer is banned`
	_ = io.MultiWriter(w)                          // want `passing http.ResponseWriter to io.MultiWriter as io.Writer is banned`
	takeCustom(w)                                  // want `passing http.ResponseWriter to httpwriter.takeCustom as .*customWriter is banned`
	_ = io.Writer(w)                               // want `converting http.ResponseWriter to io.Writer is banned`
	_ = []io.Writer{w}                             // want `widening http.ResponseWriter into \[\]io.Writer is banned`
	_ = writerHolder{w: w}                         // want `widening http.ResponseWriter into struct field of type io.Writer is banned`
	var out io.Writer = w                          // want `widening http.ResponseWriter to io.Writer is banned`
	_ = out
}

func GoodWrites(w http.ResponseWriter, r *http.Request) {
	tmpl, _ := template.New("ok").Parse(template.TemplateFromConstant("<p>{{.}}</p>"))
	_ = http.WriteHTML(w, http.StatusOK, template.HTMLFromConstant("<p>ok</p>"))
	_ = http.WriteTemplate(w, http.StatusOK, tmpl, "hi")
	_ = http.WriteNamedTemplate(w, http.StatusOK, tmpl, "ok", "hi")
	_ = http.WriteJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	_ = http.WriteText(w, http.StatusOK, "ok")
	_ = http.WriteBytes(w, http.StatusOK, "text/csv", []byte("a,b"))
	_, _ = http.Stream(w, http.StatusOK, "text/event-stream", strings.NewReader("data: ok\n\n"))
	_, _ = http.WriteDownload(w, "report.pdf", strings.NewReader("pdf"))
	_ = http.ServeSafeFile(w, r, os.PathFromConstant("static/logo.png"))
	_ = http.ServeContent(w, r, "logo.png", time.Time{}, strings.NewReader("png"))
	http.WriteNoContent(w, http.StatusNoContent)
	http.Error(w, "nope", http.StatusBadRequest)
	http.Redirect(w, r, url.FromConstant("/home"), http.StatusFound)
	_ = http.SetOriginScopedCookie(w, &http.Cookie{Name: "__Host-sid", Value: "abc", Path: "/"})
	_ = http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc"}) // want `SetCookie does not enforce Secure/HttpOnly/SameSite attributes; prefer SetSecureCookie or SetOriginScopedCookie \(OSID\)`
	_ = http.SetSecureCookie(w, &http.Cookie{Name: "sid", Value: "abc", Domain: "example.com"}) // want `SetSecureCookie with non-empty Domain "example.com" shares cookies across subdomains`
}
