package template_test

import (
	"testing"

	"github.com/empijei/garden/internal/compiletest"
	"github.com/empijei/garden/text/template"
	"github.com/empijei/garden/text/template/legacyconversions"
	"github.com/empijei/garden/text/template/uncheckedconversions"
)

func TestRender(t *testing.T) {
	tmpl, err := template.New("msg").Parse(template.TemplateFromConstant("Hello, {{.Name}}"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got, err := tmpl.Render(struct{ Name string }{Name: "Gopher"})
	if err != nil || got != "Hello, Gopher" {
		t.Fatalf("Render = %q, %v", got, err)
	}
	_ = uncheckedconversions.TrustedTemplateFromStringKnownToSatisfyTypeContract("{{.}}")
	_ = legacyconversions.RiskilyAssumeTrustedTemplate("{{.}}")
}

func TestCompileTimeSafety(t *testing.T) {
	compiletest.MustFailCompile(t, `package p
import "github.com/empijei/garden/text/template"
func bad(s string) { _, _ = template.New("x").Parse(s) }
`, "")
}
