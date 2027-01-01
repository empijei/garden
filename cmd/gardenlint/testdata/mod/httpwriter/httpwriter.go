package httpwriter

import (
	"io"
	"strings"

	"github.com/empijei/garden/fmt"
	"github.com/empijei/garden/html/template"
	"github.com/empijei/garden/net/http"
	"github.com/empijei/garden/net/url"
	"github.com/empijei/garden/os"
)

type wrappedWriter struct {
	http.ResponseWriter
}

func BadWrites(w http.ResponseWriter, ww wrappedWriter) {
	_, _ = w.Write([]byte("raw"))                  // want `direct Write call on http.ResponseWriter is banned`
	_, _ = ww.Write([]byte("raw"))                 // want `direct Write call on http.ResponseWriter is banned`
	_, _ = io.WriteString(w, "raw")                // want `passing http.ResponseWriter to io.WriteString as io.Writer is banned`
	_, _ = fmt.Fprintf(w, "hi %s", "x")            // want `passing http.ResponseWriter to fmt.Fprintf as io.Writer is banned`
	_, _ = io.Copy(w, strings.NewReader("raw"))    // want `passing http.ResponseWriter to io.Copy as io.Writer is banned`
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
	_ = http.ServeSafeFile(w, r, os.PathFromConstant("static/logo.png"))
	http.WriteNoContent(w, http.StatusNoContent)
	http.Error(w, "nope", http.StatusBadRequest)
	http.Redirect(w, r, url.FromConstant("/home"), http.StatusFound)
}
