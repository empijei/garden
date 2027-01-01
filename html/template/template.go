// Package template provides a hardened replacement for html/template with
// domain-distinct sealed types (TrustedHTML, TrustedScript, TrustedStyle,
// TrustedURL, TrustedResourceURL, TrustedTemplate) and no raw-string escape hatches.
package template

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	stdhtml "html"
	stdtmpl "html/template"
	"reflect"
	"strings"

	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/net/url"
)

type stringConstant string

// Domain-distinct sealed types. None of these can be forged from raw strings
// or converted implicitly between trust domains.
type (
	TrustedHTML     struct{ s string }
	TrustedScript   struct{ s string }
	TrustedStyle    struct{ s string }
	TrustedTemplate struct{ s string }

	TrustedURL         = url.TrustedURL
	TrustedResourceURL = url.TrustedResourceURL
)

func init() {
	raw.TrustedHTML = func(s string) any { return TrustedHTML{s: s} }
	raw.TrustedScript = func(s string) any { return TrustedScript{s: s} }
	raw.TrustedStyle = func(s string) any { return TrustedStyle{s: s} }
	raw.TrustedHTMLTemplate = func(s string) any { return TrustedTemplate{s: s} }
}

func (h TrustedHTML) String() string     { return h.s }
func (s TrustedScript) String() string   { return s.s }
func (s TrustedStyle) String() string    { return s.s }
func (t TrustedTemplate) String() string { return t.s }

// HTMLFromConstant constructs a TrustedHTML from a compile-time string literal.
func HTMLFromConstant(c stringConstant) TrustedHTML { return TrustedHTML{s: string(c)} }

// HTMLEscape escapes arbitrary plain text so it is safe to embed as HTML text.
func HTMLEscape(text string) TrustedHTML { return TrustedHTML{s: stdhtml.EscapeString(text)} }

// HTMLConcat concatenates TrustedHTML values.
func HTMLConcat(parts ...TrustedHTML) TrustedHTML {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.s)
	}
	return TrustedHTML{s: b.String()}
}

// ScriptFromConstant constructs a TrustedScript from a compile-time string literal.
func ScriptFromConstant(c stringConstant) TrustedScript { return TrustedScript{s: string(c)} }

// StyleFromConstant constructs a TrustedStyle from a compile-time string literal.
func StyleFromConstant(c stringConstant) TrustedStyle { return TrustedStyle{s: string(c)} }

// TemplateFromConstant constructs a TrustedTemplate from a compile-time string literal.
func TemplateFromConstant(c stringConstant) TrustedTemplate { return TrustedTemplate{s: string(c)} }

// FuncMap aliases html/template.FuncMap.
type FuncMap = stdtmpl.FuncMap

// Template wraps *html/template.Template without exposing raw-string Parse or
// unbuffered Execute methods.
type Template struct {
	inner *stdtmpl.Template
}

// New creates a new Template with a compile-time constant name.
func New(name stringConstant) *Template {
	return &Template{inner: stdtmpl.New(string(name))}
}

// Funcs registers template functions on t.
func (t *Template) Funcs(funcMap FuncMap) *Template {
	t.inner.Funcs(funcMap)
	return t
}

// Parse parses a TrustedTemplate into t.
func (t *Template) Parse(src TrustedTemplate) (*Template, error) {
	parsed, err := t.inner.Parse(src.s)
	if err != nil {
		return nil, err
	}
	return &Template{inner: parsed}, nil
}

// ParseFS parses templates from an embed.FS using compile-time constant patterns.
func ParseFS(fsys embed.FS, patterns ...stringConstant) (*Template, error) {
	ps := make([]string, len(patterns))
	for i, p := range patterns {
		ps[i] = string(p)
	}
	parsed, err := stdtmpl.ParseFS(fsys, ps...)
	if err != nil {
		return nil, err
	}
	return &Template{inner: parsed}, nil
}

// Render executes t with data and returns the buffered TrustedHTML output.
// It converts garden sealed types to their html/template equivalents and
// rejects any smuggled raw stdlib html/template.{HTML,JS,JSStr,CSS,URL,HTMLAttr,Srcset}.
func (t *Template) Render(data any) (TrustedHTML, error) {
	sanitized, err := convertData(data)
	if err != nil {
		return TrustedHTML{}, err
	}
	var buf bytes.Buffer
	if err := t.inner.Execute(&buf, sanitized); err != nil {
		return TrustedHTML{}, err
	}
	return TrustedHTML{s: buf.String()}, nil
}

// RenderTemplate executes the named associated template with data.
func (t *Template) RenderTemplate(name string, data any) (TrustedHTML, error) {
	sanitized, err := convertData(data)
	if err != nil {
		return TrustedHTML{}, err
	}
	var buf bytes.Buffer
	if err := t.inner.ExecuteTemplate(&buf, name, sanitized); err != nil {
		return TrustedHTML{}, err
	}
	return TrustedHTML{s: buf.String()}, nil
}

func isForbiddenStdlibEscapeType(v any) bool {
	switch v.(type) {
	case stdtmpl.HTML, stdtmpl.JS, stdtmpl.JSStr, stdtmpl.CSS, stdtmpl.URL, stdtmpl.HTMLAttr, stdtmpl.Srcset:
		return true
	}
	return false
}

// convertData recursively walks template data (values, pointers, maps, slices,
// arrays, and exported struct fields) to bridge garden's sealed trust types
// with stdlib html/template:
//
//  1. Translation: garden's TrustedHTML, TrustedScript, TrustedStyle,
//     TrustedURL, and TrustedResourceURL are sealed structs with unexported
//     fields so callers cannot forge them from raw strings. Because stdlib
//     html/template only recognizes its own defined string types (HTML, JS,
//     CSS, URL) as pre-escaped, convertData translates each garden value into
//     the matching stdlib type so it is not double-escaped or rejected. Structs
//     containing sealed fields are projected into map[string]any so template
//     field references (e.g. {{.Field}}) continue to resolve normally.
//  2. Defense-in-depth rejection: while traversing the full data graph,
//     convertData rejects any raw stdlib html/template escape type (HTML, JS,
//     JSStr, CSS, URL, HTMLAttr, Srcset) so unhardened values cannot be
//     smuggled past garden's type boundary even if gardenlint is bypassed.
func convertData(data any) (any, error) {
	if data == nil {
		return nil, nil
	}
	if isForbiddenStdlibEscapeType(data) {
		return nil, fmt.Errorf("garden/html/template: raw stdlib escape type %T is forbidden; use garden sealed types", data)
	}
	switch v := data.(type) {
	case TrustedHTML:
		return stdtmpl.HTML(v.s), nil
	case TrustedScript:
		return stdtmpl.JS(v.s), nil
	case TrustedStyle:
		return stdtmpl.CSS(v.s), nil
	case TrustedURL:
		return stdtmpl.URL(v.String()), nil
	case TrustedResourceURL:
		return stdtmpl.URL(v.String()), nil
	}

	rv := reflect.ValueOf(data)
	switch rv.Kind() {
	case reflect.Map:
		out := reflect.MakeMapWithSize(reflect.MapOf(rv.Type().Key(), reflect.TypeOf((*any)(nil)).Elem()), rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			cv, err := convertData(iter.Value().Interface())
			if err != nil {
				return nil, err
			}
			if cv == nil {
				out.SetMapIndex(iter.Key(), reflect.Zero(reflect.TypeOf((*any)(nil)).Elem()))
			} else {
				out.SetMapIndex(iter.Key(), reflect.ValueOf(cv))
			}
		}
		return out.Interface(), nil
	case reflect.Slice, reflect.Array:
		out := make([]any, rv.Len())
		for i := 0; i < rv.Len(); i++ {
			cv, err := convertData(rv.Index(i).Interface())
			if err != nil {
				return nil, err
			}
			out[i] = cv
		}
		return out, nil
	case reflect.Pointer:
		if rv.IsNil() {
			return nil, nil
		}
		return convertData(rv.Elem().Interface())
	case reflect.Struct:
		// Check exported fields for forbidden stdlib escape types or nested garden sealed types.
		rt := rv.Type()
		needsMap := false
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			if !f.IsExported() {
				continue
			}
			fv := rv.Field(i).Interface()
			if isForbiddenStdlibEscapeType(fv) {
				return nil, fmt.Errorf("garden/html/template: field %s has forbidden raw stdlib escape type %T", f.Name, fv)
			}
			switch fv.(type) {
			case TrustedHTML, TrustedScript, TrustedStyle, TrustedURL, TrustedResourceURL:
				needsMap = true
			default:
				kind := reflect.ValueOf(fv).Kind()
				if kind == reflect.Struct || kind == reflect.Map || kind == reflect.Slice || kind == reflect.Array || kind == reflect.Pointer {
					if _, err := convertData(fv); err != nil {
						return nil, err
					}
				}
			}
		}
		if !needsMap {
			return data, nil
		}
		m := make(map[string]any, rt.NumField())
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			if !f.IsExported() {
				continue
			}
			cv, err := convertData(rv.Field(i).Interface())
			if err != nil {
				return nil, err
			}
			m[f.Name] = cv
		}
		return m, nil
	}
	return data, nil
}

// ErrNilTemplate is returned when attempting to render a nil Template.
var ErrNilTemplate = errors.New("garden/html/template: nil template")
