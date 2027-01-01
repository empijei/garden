// Package template provides a hardened replacement for text/template requiring
// TrustedTemplate values to prevent Server-Side Template Injection (SSTI).
// Do NOT use text/template to generate HTML; use garden/html/template instead.
package template

import (
	"bytes"
	"embed"
	"errors"
	stdtext "text/template"

	"github.com/empijei/garden/internal/raw"
)

// ErrNilTemplate is returned when attempting to render a nil Template.
var ErrNilTemplate = errors.New("garden/text/template: nil template")

type stringConstant string

// TrustedTemplate represents a non-HTML template source from a compile-time
// constant or embed.FS. It is distinct from html/template.TrustedTemplate.
type TrustedTemplate struct {
	s string
}

func init() {
	raw.TrustedTextTemplate = func(s string) any { return TrustedTemplate{s: s} }
}

func (t TrustedTemplate) String() string { return t.s }

// TemplateFromConstant constructs a TrustedTemplate from a compile-time constant.
func TemplateFromConstant(c stringConstant) TrustedTemplate {
	return TrustedTemplate{s: string(c)}
}

// FuncMap aliases text/template.FuncMap.
type FuncMap = stdtext.FuncMap

// Template wraps *text/template.Template without exposing raw-string Parse.
type Template struct {
	inner *stdtext.Template
}

// New creates a new text Template with a compile-time constant name.
func New(name stringConstant) *Template {
	return &Template{inner: stdtext.New(string(name))}
}

func (t *Template) Funcs(funcMap FuncMap) *Template {
	t.inner.Funcs(funcMap)
	return t
}

func (t *Template) Parse(src TrustedTemplate) (*Template, error) {
	parsed, err := t.inner.Parse(src.s)
	if err != nil {
		return nil, err
	}
	return &Template{inner: parsed}, nil
}

func ParseFS(fsys embed.FS, patterns ...stringConstant) (*Template, error) {
	ps := make([]string, len(patterns))
	for i, p := range patterns {
		ps[i] = string(p)
	}
	parsed, err := stdtext.ParseFS(fsys, ps...)
	if err != nil {
		return nil, err
	}
	return &Template{inner: parsed}, nil
}

// Must wraps a (*Template, error) call and panics if err != nil.
func Must(t *Template, err error) *Template {
	if err != nil {
		panic(err)
	}
	return t
}

func (t *Template) Clone() (*Template, error) {
	if t == nil || t.inner == nil {
		return nil, ErrNilTemplate
	}
	c, err := t.inner.Clone()
	if err != nil {
		return nil, err
	}
	return &Template{inner: c}, nil
}

func (t *Template) Lookup(name string) *Template {
	if t == nil || t.inner == nil {
		return nil
	}
	sub := t.inner.Lookup(name)
	if sub == nil {
		return nil
	}
	return &Template{inner: sub}
}

// Render executes the template into a plain string (never TrustedHTML).
func (t *Template) Render(data any) (string, error) {
	if t == nil || t.inner == nil {
		return "", ErrNilTemplate
	}
	var buf bytes.Buffer
	if err := t.inner.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// RenderTemplate executes the named associated template into a plain string.
func (t *Template) RenderTemplate(name string, data any) (string, error) {
	if t == nil || t.inner == nil {
		return "", ErrNilTemplate
	}
	var buf bytes.Buffer
	if err := t.inner.ExecuteTemplate(&buf, name, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}
