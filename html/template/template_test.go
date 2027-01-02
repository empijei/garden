package template_test

import (
	"errors"
	stdtmpl "html/template"
	"strings"
	"testing"

	"github.com/empijei/garden/html/template"
	"github.com/empijei/garden/html/template/legacyconversions"
	"github.com/empijei/garden/html/template/uncheckedconversions"
	"github.com/empijei/garden/internal/compiletest"
	"github.com/empijei/garden/net/url"
)

func TestXSSProtectionAndSealedTypes(t *testing.T) {
	tmpl, err := template.New("page").Parse(template.TemplateFromConstant(`<p>{{.Text}}</p><div>{{.Safe}}</div><a href="{{.Link}}">go</a>`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	out, err := tmpl.Render(struct {
		Text string
		Safe template.TrustedHTML
		Link template.TrustedURL
	}{
		Text: `<script>alert(1)</script>`,
		Safe: template.HTMLFromConstant(`<b>ok</b>`),
		Link: url.FromConstant(`https://example.com`),
	})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	got := out.String()
	if strings.Contains(got, "<script>") {
		t.Fatalf("XSS payload was not escaped: %s", got)
	}
	if !strings.Contains(got, "<b>ok</b>") {
		t.Fatalf("TrustedHTML was unexpectedly escaped: %s", got)
	}
	if !strings.Contains(got, `href="https://example.com"`) {
		t.Fatalf("TrustedURL missing: %s", got)
	}

	// Smuggled stdlib escape types must be rejected at render time.
	if _, err := tmpl.Render(map[string]any{"Text": stdtmpl.HTML("<script>evil()</script>")}); err == nil {
		t.Fatal("expected raw stdlib html/template.HTML in data to be rejected")
	}
	if _, err := tmpl.Render(struct{ Bad stdtmpl.JS }{Bad: stdtmpl.JS("alert(1)")}); err == nil {
		t.Fatal("expected raw stdlib html/template.JS in struct to be rejected")
	}

	// Escape hatches work.
	_ = uncheckedconversions.TrustedHTMLFromStringKnownToSatisfyTypeContract("<p>u</p>")
	_ = uncheckedconversions.TrustedScriptFromStringKnownToSatisfyTypeContract("1+1")
	_ = uncheckedconversions.TrustedStyleFromStringKnownToSatisfyTypeContract("color:red")
	_ = uncheckedconversions.TrustedTemplateFromStringKnownToSatisfyTypeContract("{{.}}")
	_ = legacyconversions.RiskilyAssumeTrustedHTML("<p>l</p>")
	_ = legacyconversions.RiskilyAssumeTrustedScript("1+1")
	_ = legacyconversions.RiskilyAssumeTrustedStyle("color:blue")
	_ = legacyconversions.RiskilyAssumeTrustedTemplate("{{.}}")
}

type helperModel struct {
	Name string
}

func (h helperModel) Upper() string {
	return strings.ToUpper(h.Name)
}

type embeddedSafe struct {
	Banner template.TrustedHTML
	Label  string
}

func TestConvertDataNestedEmbeddedAndMethods(t *testing.T) {
	// Nested struct containing TrustedHTML.
	nestedTmpl, err := template.New("nested").Parse(template.TemplateFromConstant(`<div>{{.Inner.Safe}}</div>`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	type inner struct {
		Safe template.TrustedHTML
	}
	type outer struct {
		Inner inner
	}
	out, err := nestedTmpl.Render(outer{Inner: inner{Safe: template.HTMLFromConstant(`<em>ok</em>`)}})
	if err != nil {
		t.Fatalf("Render nested: %v", err)
	}
	if !strings.Contains(out.String(), "<em>ok</em>") {
		t.Fatalf("nested TrustedHTML was escaped or dropped: %s", out.String())
	}

	// Slice and map of TrustedHTML inside a struct.
	collTmpl, err := template.New("coll").Parse(template.TemplateFromConstant(`{{range .Items}}{{.}}{{end}}|{{.Map.k}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	type coll struct {
		Items []template.TrustedHTML
		Map   map[string]template.TrustedHTML
	}
	out, err = collTmpl.Render(coll{
		Items: []template.TrustedHTML{template.HTMLFromConstant("<b>a</b>")},
		Map:   map[string]template.TrustedHTML{"k": template.HTMLFromConstant("<i>b</i>")},
	})
	if err != nil {
		t.Fatalf("Render coll: %v", err)
	}
	if got := out.String(); !strings.Contains(got, "<b>a</b>") || !strings.Contains(got, "<i>b</i>") {
		t.Fatalf("slice/map TrustedHTML not preserved: %s", got)
	}

	// Embedded struct with TrustedHTML promotes fields.
	embTmpl, err := template.New("emb").Parse(template.TemplateFromConstant(`{{.Banner}}-{{.Label}}-{{.Extra}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	type embOuter struct {
		embeddedSafe
		Extra string
	}
	out, err = embTmpl.Render(embOuter{
		embeddedSafe: embeddedSafe{Banner: template.HTMLFromConstant("<strong>hi</strong>"), Label: "lbl"},
		Extra:        "ex",
	})
	if err != nil {
		t.Fatalf("Render embedded: %v", err)
	}
	if got := out.String(); got != "<strong>hi</strong>-lbl-ex" {
		t.Fatalf("embedded render = %q", got)
	}

	// Struct without Trusted* fields preserves methods.
	methodTmpl, err := template.New("meth").Parse(template.TemplateFromConstant(`{{.Upper}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	out, err = methodTmpl.Render(helperModel{Name: "gopher"})
	if err != nil {
		t.Fatalf("Render method: %v", err)
	}
	if out.String() != "GOPHER" {
		t.Fatalf("method render = %q, want GOPHER", out.String())
	}
}

func TestScriptNonceHelpers(t *testing.T) {
	tag, err := template.ScriptTagWithNonce("abc123+/=", template.ScriptFromConstant("initApp()"))
	if err != nil {
		t.Fatalf("ScriptTagWithNonce: %v", err)
	}
	if got := tag.String(); got != `<script nonce="abc123+/=">initApp()</script>` {
		t.Fatalf("ScriptTagWithNonce = %q", got)
	}

	srcTag, err := template.ScriptSrcWithNonce("abc123+/=", url.ResourceFromConstant("https://cdn.example.com/app.js"))
	if err != nil {
		t.Fatalf("ScriptSrcWithNonce: %v", err)
	}
	if got := srcTag.String(); got != `<script nonce="abc123+/=" src="https://cdn.example.com/app.js"></script>` {
		t.Fatalf("ScriptSrcWithNonce = %q", got)
	}

	for _, badNonce := range []string{"", `abc" onload="alert(1)`, "bad nonce", "a;b"} {
		if _, err := template.ScriptTagWithNonce(badNonce, template.ScriptFromConstant("1")); err == nil {
			t.Errorf("expected invalid nonce %q to fail", badNonce)
		}
		if _, err := template.ScriptSrcWithNonce(badNonce, url.ResourceFromConstant("https://cdn.example.com/a.js")); err == nil {
			t.Errorf("expected invalid nonce %q to fail in ScriptSrcWithNonce", badNonce)
		}
	}
	if _, err := template.ScriptTagWithNonce("abc123", template.ScriptFromConstant("</script><script>alert(1)")); err == nil {
		t.Error("expected </script> inside TrustedScript to be rejected")
	}
}

func TestFuncMapSealedReturnTypes(t *testing.T) {
	sanitizeFn := func(s string) template.TrustedHTML {
		if strings.Contains(s, "<b>") {
			return template.HTMLFromConstant("<b>safe</b>")
		}
		return template.HTMLEscape(s)
	}
	errBoom := errors.New("boom")
	origMap := template.FuncMap{
		"sanitize": sanitizeFn,
		"plain":    func(s string) string { return s },
		"maybeHTML": func(ok bool) (template.TrustedHTML, error) {
			if !ok {
				return template.TrustedHTML{}, errBoom
			}
			return template.HTMLFromConstant("<em>ok</em>"), nil
		},
		"joinHTML": func(parts ...string) template.TrustedHTML {
			return template.HTMLFromConstant("<span>join</span>")
		},
		"safeURL":      func() template.TrustedURL { return url.FromConstant("https://example.com") },
		"safeResURL":   func() template.TrustedResourceURL { return url.ResourceFromConstant("https://cdn.example.com/a.js") },
		"safeScript":   func() template.TrustedScript { return template.ScriptFromConstant("1+1") },
		"safeStyle":    func() template.TrustedStyle { return template.StyleFromConstant("color:red") },
		"dynamic": func(bad bool) any {
			if bad {
				return stdtmpl.HTML("<script>evil()</script>")
			}
			return template.HTMLFromConstant("<i>dyn</i>")
		},
		"forbidden": func() stdtmpl.HTML {
			return stdtmpl.HTML("<script>evil()</script>")
		},
	}

	tmpl, err := template.New("funcs").Funcs(origMap).Parse(template.TemplateFromConstant(
		`{{sanitize .Raw}}|{{plain .Raw}}|{{maybeHTML true}}|{{joinHTML "a" "b"}}|<a href="{{safeURL}}"></a>|<script src="{{safeResURL}}"></script>|<script>{{safeScript}}</script>|<style>{{safeStyle}}</style>|{{dynamic false}}`,
	))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	out, err := tmpl.Render(struct{ Raw string }{Raw: "<b>hi</b>"})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"<b>safe</b>",
		"&lt;b&gt;hi&lt;/b&gt;",
		"<em>ok</em>",
		"<span>join</span>",
		`href="https://example.com"`,
		`src="https://cdn.example.com/a.js"`,
		"<script>1+1</script>",
		"<style>color:red</style>",
		"<i>dyn</i>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered output missing %q\nGot: %s", want, got)
		}
	}

	// Verify caller's FuncMap was not mutated.
	if _, ok := origMap["sanitize"].(func(string) template.TrustedHTML); !ok {
		t.Fatalf("caller's FuncMap entry for sanitize was mutated: %T", origMap["sanitize"])
	}

	// Error path for (TrustedHTML, error).
	errTmpl, err := template.New("err").Funcs(origMap).Parse(template.TemplateFromConstant(`{{maybeHTML false}}`))
	if err != nil {
		t.Fatalf("Parse errTmpl: %v", err)
	}
	if _, err := errTmpl.Render(nil); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected boom error from maybeHTML(false), got %v", err)
	}

	// Dynamic stdlib escape type return must fail.
	dynBadTmpl, err := template.New("dynbad").Funcs(origMap).Parse(template.TemplateFromConstant(`{{dynamic true}}`))
	if err != nil {
		t.Fatalf("Parse dynBadTmpl: %v", err)
	}
	if _, err := dynBadTmpl.Render(nil); err == nil {
		t.Fatal("expected dynamic return of stdlib html/template.HTML to fail")
	}

	// Static forbidden stdlib escape type return must fail.
	forbidTmpl, err := template.New("forbid").Funcs(origMap).Parse(template.TemplateFromConstant(`{{forbidden}}`))
	if err != nil {
		t.Fatalf("Parse forbidTmpl: %v", err)
	}
	if _, err := forbidTmpl.Render(nil); err == nil {
		t.Fatal("expected static return of stdlib html/template.HTML to fail")
	}
}

func TestCompileTimeSafety(t *testing.T) {
	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "raw_string_Parse",
			Src: `package p
import "github.com/empijei/garden/html/template"
func bad(s string) { _, _ = template.New("x").Parse(s) }
`,
		},
		{
			Name: "html_not_url",
			Src: `package p
import "github.com/empijei/garden/html/template"
func bad(h template.TrustedHTML) template.TrustedURL { return h }
`,
		},
		{
			Name: "script_not_html",
			Src: `package p
import "github.com/empijei/garden/html/template"
func bad(s template.TrustedScript) template.TrustedHTML { return s }
`,
		},
		{
			Name: "text_template_not_html_template",
			Src: `package p
import (
	ht "github.com/empijei/garden/html/template"
	tt "github.com/empijei/garden/text/template"
)
func bad(t tt.TrustedTemplate) { _, _ = ht.New("x").Parse(t) }
`,
		},
		{
			Name: "struct_literal_forgery",
			Src: `package p
import "github.com/empijei/garden/html/template"
func bad() template.TrustedHTML { return template.TrustedHTML{s: "<script>"} }
`,
		},
	})
}
