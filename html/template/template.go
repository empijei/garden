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
	"io"
	"net/http"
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

// ErrInvalidNonce is returned when a CSP nonce is empty or contains disallowed characters.
var ErrInvalidNonce = errors.New("garden/html/template: invalid CSP nonce")

func isValidNonce(nonce string) bool {
	if len(nonce) == 0 || len(nonce) > 256 {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ScriptTagWithNonce builds a <script nonce="...">...</script> TrustedHTML
// element from a validated base64/base64url CSP nonce and a TrustedScript body.
func ScriptTagWithNonce(nonce string, script TrustedScript) (TrustedHTML, error) {
	if !isValidNonce(nonce) {
		return TrustedHTML{}, ErrInvalidNonce
	}
	if strings.Contains(strings.ToLower(script.s), "</script") {
		return TrustedHTML{}, errors.New("garden/html/template: TrustedScript must not contain </script")
	}
	return TrustedHTML{s: `<script nonce="` + nonce + `">` + script.s + `</script>`}, nil
}

// ScriptSrcWithNonce builds a <script nonce="..." src="..."></script>
// TrustedHTML element from a validated CSP nonce and a TrustedResourceURL.
func ScriptSrcWithNonce(nonce string, src TrustedResourceURL) (TrustedHTML, error) {
	if !isValidNonce(nonce) {
		return TrustedHTML{}, ErrInvalidNonce
	}
	return TrustedHTML{s: `<script nonce="` + nonce + `" src="` + stdhtml.EscapeString(src.String()) + `"></script>`}, nil
}

// TemplateFromConstant constructs a TrustedTemplate from a compile-time string literal.
func TemplateFromConstant(c stringConstant) TrustedTemplate { return TrustedTemplate{s: string(c)} }

// FuncMap aliases html/template.FuncMap.
type FuncMap = stdtmpl.FuncMap

// Template wraps *html/template.Template without exposing raw-string Parse or
// unbuffered Execute methods.
//
// TODO: this is missing a lot of methods fromt html/template. Implement them.
type Template struct {
	inner *stdtmpl.Template
}

// New creates a new Template with a compile-time constant name.
func New(name stringConstant) *Template {
	return &Template{inner: stdtmpl.New(string(name))}
}

// Funcs registers template functions on t, wrapping functions that return
// garden sealed types so html/template renders them without double-escaping.
func (t *Template) Funcs(funcMap FuncMap) *Template {
	t.inner.Funcs(wrapFuncMap(funcMap))
	return t
}

var (
	anyType                 = reflect.TypeFor[any]()
	errorType               = reflect.TypeFor[error]()
	trustedHTMLType         = reflect.TypeFor[TrustedHTML]()
	trustedScriptType       = reflect.TypeFor[TrustedScript]()
	trustedStyleType        = reflect.TypeFor[TrustedStyle]()
	trustedURLType          = reflect.TypeFor[TrustedURL]()
	trustedResourceURLType  = reflect.TypeFor[TrustedResourceURL]()
	stdHTMLType             = reflect.TypeFor[stdtmpl.HTML]()
	stdJSType               = reflect.TypeFor[stdtmpl.JS]()
	stdJSStrType            = reflect.TypeFor[stdtmpl.JSStr]()
	stdCSSType              = reflect.TypeFor[stdtmpl.CSS]()
	stdURLType              = reflect.TypeFor[stdtmpl.URL]()
	stdHTMLAttrType         = reflect.TypeFor[stdtmpl.HTMLAttr]()
	stdSrcsetType           = reflect.TypeFor[stdtmpl.Srcset]()
)

func wrapFuncMap(funcMap FuncMap) stdtmpl.FuncMap {
	if funcMap == nil {
		return nil
	}
	wrapped := make(stdtmpl.FuncMap, len(funcMap))
	for name, fn := range funcMap {
		wrapped[name] = wrapTemplateFunc(fn)
	}
	return wrapped
}

func sealedReturnMapping(t reflect.Type) (reflect.Type, func(any) any, bool) {
	switch t {
	case trustedHTMLType:
		return stdHTMLType, func(v any) any { return stdtmpl.HTML(v.(TrustedHTML).s) }, true
	case trustedScriptType:
		return stdJSType, func(v any) any { return stdtmpl.JS(v.(TrustedScript).s) }, true
	case trustedStyleType:
		return stdCSSType, func(v any) any { return stdtmpl.CSS(v.(TrustedStyle).s) }, true
	case trustedURLType:
		return stdURLType, func(v any) any { return stdtmpl.URL(v.(TrustedURL).String()) }, true
	case trustedResourceURLType:
		return stdURLType, func(v any) any { return stdtmpl.URL(v.(TrustedResourceURL).String()) }, true
	default:
		return nil, nil, false
	}
}

func isForbiddenStdlibEscapeReflectType(t reflect.Type) bool {
	switch t {
	case stdHTMLType, stdJSType, stdJSStrType, stdCSSType, stdURLType, stdHTMLAttrType, stdSrcsetType:
		return true
	default:
		return false
	}
}

func wrapTemplateFunc(fn any) any {
	if fn == nil {
		return nil
	}
	rv := reflect.ValueOf(fn)
	ft := rv.Type()
	if ft.Kind() != reflect.Func {
		return fn
	}
	numOut := ft.NumOut()
	if numOut != 1 && numOut != 2 {
		return fn
	}

	inTypes := make([]reflect.Type, ft.NumIn())
	for i := range inTypes {
		inTypes[i] = ft.In(i)
	}
	call := func(args []reflect.Value) []reflect.Value {
		if ft.IsVariadic() {
			return rv.CallSlice(args)
		}
		return rv.Call(args)
	}

	out0 := ft.Out(0)
	if stdOut, conv, ok := sealedReturnMapping(out0); ok {
		outTypes := make([]reflect.Type, numOut)
		outTypes[0] = stdOut
		if numOut == 2 {
			outTypes[1] = ft.Out(1)
		}
		wrapperType := reflect.FuncOf(inTypes, outTypes, ft.IsVariadic())
		return reflect.MakeFunc(wrapperType, func(args []reflect.Value) []reflect.Value {
			res := call(args)
			converted := reflect.ValueOf(conv(res[0].Interface()))
			if numOut == 2 {
				return []reflect.Value{converted, res[1]}
			}
			return []reflect.Value{converted}
		}).Interface()
	}

	if isForbiddenStdlibEscapeReflectType(out0) {
		wrapperType := reflect.FuncOf(inTypes, []reflect.Type{anyType, errorType}, ft.IsVariadic())
		err := fmt.Errorf("garden/html/template: template function returning raw stdlib escape type %s is forbidden; use garden sealed types", out0)
		return reflect.MakeFunc(wrapperType, func(_ []reflect.Value) []reflect.Value {
			return []reflect.Value{reflect.Zero(anyType), reflect.ValueOf(err)}
		}).Interface()
	}

	if out0.Kind() == reflect.Interface {
		wrapperType := reflect.FuncOf(inTypes, []reflect.Type{anyType, errorType}, ft.IsVariadic())
		return reflect.MakeFunc(wrapperType, func(args []reflect.Value) []reflect.Value {
			res := call(args)
			if numOut == 2 && !res[1].IsNil() {
				return []reflect.Value{reflect.Zero(anyType), res[1]}
			}
			cv, _, err := convertData(res[0].Interface(), map[uintptr]bool{})
			if err != nil {
				return []reflect.Value{reflect.Zero(anyType), reflect.ValueOf(err)}
			}
			if cv == nil {
				return []reflect.Value{reflect.Zero(anyType), reflect.Zero(errorType)}
			}
			return []reflect.Value{reflect.ValueOf(cv), reflect.Zero(errorType)}
		}).Interface()
	}

	return fn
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
func (t *Template) ParseFS(fsys embed.FS, patterns ...stringConstant) (*Template, error) {
	ps := make([]string, len(patterns))
	for i, p := range patterns {
		ps[i] = string(p)
	}
	parsed, err := t.inner.ParseFS(fsys, ps...)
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

// Must is a helper that wraps a call to a function returning (*Template, error)
// and panics if the error is non-nil.
func Must(t *Template, err error) *Template {
	if err != nil {
		panic(err)
	}
	return t
}

// Clone returns a duplicate of the template.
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

// Lookup returns the template with the given name associated with t, or nil.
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

// Render executes t with data and returns the buffered TrustedHTML output.
//
// It converts garden sealed types to their html/template equivalents and
// rejects any smuggled raw stdlib html/template.{HTML,JS,JSStr,CSS,URL,HTMLAttr,Srcset}.
func (t *Template) Render(data any) (TrustedHTML, error) {
	if t == nil || t.inner == nil {
		return TrustedHTML{}, ErrNilTemplate
	}
	sanitized, _, err := convertData(data, map[uintptr]bool{})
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
//
// It converts garden sealed types to their html/template equivalents and
// rejects any smuggled raw stdlib html/template.{HTML,JS,JSStr,CSS,URL,HTMLAttr,Srcset}.
func (t *Template) RenderTemplate(name string, data any) (TrustedHTML, error) {
	if t == nil || t.inner == nil {
		return TrustedHTML{}, ErrNilTemplate
	}
	sanitized, _, err := convertData(data, map[uintptr]bool{})
	if err != nil {
		return TrustedHTML{}, err
	}
	var buf bytes.Buffer
	if err := t.inner.ExecuteTemplate(&buf, name, sanitized); err != nil {
		return TrustedHTML{}, err
	}
	return TrustedHTML{s: buf.String()}, nil
}

func setHeaders(wr io.Writer) {
	hwr, ok := wr.(http.ResponseWriter)
	if !ok {
		return
	}
	h := hwr.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
}

// Execute executes t with data.
//
// It converts garden sealed types to their html/template equivalents and
// rejects any smuggled raw stdlib html/template.{HTML,JS,JSStr,CSS,URL,HTMLAttr,Srcset}.
// TODO: write tests for this.
func (t *Template) Execute(wr io.Writer, data any) error {
	if t == nil || t.inner == nil {
		return ErrNilTemplate
	}
	sanitized, _, err := convertData(data, map[uintptr]bool{})
	if err != nil {
		return err
	}
	setHeaders(wr)
	if err := t.inner.Execute(wr, sanitized); err != nil {
		return err
	}
	return nil
}

// ExecuteTemplate executes the named associated template with data.
//
// It converts garden sealed types to their html/template equivalents and
// rejects any smuggled raw stdlib html/template.{HTML,JS,JSStr,CSS,URL,HTMLAttr,Srcset}.
// TODO: write tests for this.
func (t *Template) ExecuteTemplate(wr io.Writer, name string, data any) error {
	if t == nil || t.inner == nil {
		return ErrNilTemplate
	}
	sanitized, _, err := convertData(data, map[uintptr]bool{})
	if err != nil {
		return err
	}
	setHeaders(wr)
	if err := t.inner.ExecuteTemplate(wr, name, sanitized); err != nil {
		return err
	}
	return nil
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
//     containing sealed fields (directly or nested) are projected into
//     map[string]any (promoting exported fields from embedded structs) so
//     template field references (e.g. {{.Field}}) resolve normally. Structs
//     with no sealed fields anywhere inside are returned untouched so their
//     methods remain callable.
//  2. Defense-in-depth rejection: while traversing the full data graph,
//     convertData rejects any raw stdlib html/template escape type (HTML, JS,
//     JSStr, CSS, URL, HTMLAttr, Srcset) so unhardened values cannot be
//     smuggled past garden's type boundary even if gardenlint is bypassed.
func convertData(data any, visiting map[uintptr]bool) (any, bool, error) {
	if data == nil {
		return nil, false, nil
	}
	if isForbiddenStdlibEscapeType(data) {
		return nil, false, fmt.Errorf("garden/html/template: raw stdlib escape type %T is forbidden; use garden sealed types", data)
	}
	switch v := data.(type) {
	case TrustedHTML:
		return stdtmpl.HTML(v.s), true, nil
	case TrustedScript:
		return stdtmpl.JS(v.s), true, nil
	case TrustedStyle:
		return stdtmpl.CSS(v.s), true, nil
	case TrustedURL:
		return stdtmpl.URL(v.String()), true, nil
	case TrustedResourceURL:
		return stdtmpl.URL(v.String()), true, nil
	}

	rv := reflect.ValueOf(data)
	switch rv.Kind() {
	case reflect.Map:
		ptr := rv.Pointer()
		if ptr != 0 {
			if visiting[ptr] {
				return data, false, nil
			}
			visiting[ptr] = true
			defer delete(visiting, ptr)
		}
		out := reflect.MakeMapWithSize(reflect.MapOf(rv.Type().Key(), reflect.TypeOf((*any)(nil)).Elem()), rv.Len())
		changed := false
		iter := rv.MapRange()
		for iter.Next() {
			orig := iter.Value().Interface()
			cv, ch, err := convertData(orig, visiting)
			if err != nil {
				return nil, false, err
			}
			if ch {
				changed = true
			}
			if cv == nil {
				out.SetMapIndex(iter.Key(), reflect.Zero(reflect.TypeOf((*any)(nil)).Elem()))
			} else {
				out.SetMapIndex(iter.Key(), reflect.ValueOf(cv))
			}
		}
		if !changed {
			return data, false, nil
		}
		return out.Interface(), true, nil
	case reflect.Slice, reflect.Array:
		var ptr uintptr
		if rv.Kind() == reflect.Slice && rv.Len() > 0 {
			ptr = rv.Pointer()
			if ptr != 0 {
				if visiting[ptr] {
					return data, false, nil
				}
				visiting[ptr] = true
				defer delete(visiting, ptr)
			}
		}
		out := make([]any, rv.Len())
		changed := false
		for i := 0; i < rv.Len(); i++ {
			cv, ch, err := convertData(rv.Index(i).Interface(), visiting)
			if err != nil {
				return nil, false, err
			}
			if ch {
				changed = true
			}
			out[i] = cv
		}
		if !changed {
			return data, false, nil
		}
		return out, true, nil
	case reflect.Pointer:
		if rv.IsNil() {
			return nil, false, nil
		}
		ptr := rv.Pointer()
		if ptr != 0 {
			if visiting[ptr] {
				return data, false, nil
			}
			visiting[ptr] = true
			defer delete(visiting, ptr)
		}
		cv, ch, err := convertData(rv.Elem().Interface(), visiting)
		if err != nil {
			return nil, false, err
		}
		if !ch {
			return data, false, nil
		}
		return cv, true, nil
	case reflect.Struct:
		rt := rv.Type()
		needsMap := false
		convertedFields := make(map[string]any, rt.NumField())
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			if !f.IsExported() && !f.Anonymous {
				continue
			}
			// Handle unexported embedded struct types by promoting only their
			// exported fields (f.Interface() would panic on unexported fields).
			if !f.IsExported() && f.Anonymous {
				fvVal := rv.Field(i)
				if fvVal.Kind() == reflect.Pointer {
					if fvVal.IsNil() {
						continue
					}
					fvVal = fvVal.Elem()
				}
				if fvVal.Kind() == reflect.Struct {
					ft := fvVal.Type()
					for j := 0; j < ft.NumField(); j++ {
						ef := ft.Field(j)
						if !ef.IsExported() {
							continue
						}
						ev, ech, err := convertData(fvVal.Field(j).Interface(), visiting)
						if err != nil {
							return nil, false, err
						}
						if ech {
							needsMap = true
						}
						if _, exists := convertedFields[ef.Name]; !exists {
							convertedFields[ef.Name] = ev
						}
					}
				}
				continue
			}
			fv := rv.Field(i).Interface()
			if isForbiddenStdlibEscapeType(fv) {
				return nil, false, fmt.Errorf("garden/html/template: field %s has forbidden raw stdlib escape type %T", f.Name, fv)
			}
			cv, ch, err := convertData(fv, visiting)
			if err != nil {
				return nil, false, err
			}
			if ch {
				needsMap = true
			}
			convertedFields[f.Name] = cv
			// Promote exported fields from anonymous (embedded) structs so
			// {{.PromotedField}} continues to resolve after map projection.
			if f.Anonymous {
				if cm, ok := cv.(map[string]any); ok {
					for k, v := range cm {
						if _, exists := convertedFields[k]; !exists {
							convertedFields[k] = v
						}
					}
				} else {
					fvVal := rv.Field(i)
					if fvVal.Kind() == reflect.Pointer && !fvVal.IsNil() {
						fvVal = fvVal.Elem()
					}
					if fvVal.Kind() == reflect.Struct {
						ft := fvVal.Type()
						for j := 0; j < ft.NumField(); j++ {
							ef := ft.Field(j)
							if !ef.IsExported() {
								continue
							}
							if _, exists := convertedFields[ef.Name]; !exists {
								ev, _, err := convertData(fvVal.Field(j).Interface(), visiting)
								if err != nil {
									return nil, false, err
								}
								convertedFields[ef.Name] = ev
							}
						}
					}
				}
			}
		}
		if !needsMap {
			return data, false, nil
		}
		return convertedFields, true, nil
	}
	return data, false, nil
}

// ErrNilTemplate is returned when attempting to render a nil Template.
var ErrNilTemplate = errors.New("garden/html/template: nil template")
