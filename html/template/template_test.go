package template_test

import (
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
