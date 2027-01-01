// Package gardenlint implements static analysis enforcing garden's invariants:
//
//  1. Banned & replaced stdlib imports, plus gating legacyconversions and
//     uncheckedconversions.
//  2. Prevention of the Go generics ~string constructor bypass (passing a
//     stringConstant-taking constructor as a function value or instantiating a
//     generic function with an unexported garden stringConstant type).
//  3. Safe http.ResponseWriter usage (banning raw w.Write, io.WriteString,
//     fmt.Fprint*, io.Copy, and widening to io.Writer outside garden/net/http).
package gardenlint

import (
	"fmt"
	"go/ast"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
)

const gardenPrefix = "github.com/empijei/garden/"

// ReplacedStdlib maps stdlib import paths to their hardened garden equivalents.
var ReplacedStdlib = map[string]string{
	"database/sql":      gardenPrefix + "database/sql",
	"os":                gardenPrefix + "os",
	"os/exec":           gardenPrefix + "os/exec",
	"net":               gardenPrefix + "net",
	"net/http":          gardenPrefix + "net/http",
	"net/http/httputil": gardenPrefix + "net/http/httputil",
	"net/http/pprof":    gardenPrefix + "net/http/pprof",
	"net/url":           gardenPrefix + "net/url",
	"html":              gardenPrefix + "html",
	"html/template":     gardenPrefix + "html/template",
	"text/template":     gardenPrefix + "text/template",
	"crypto/tls":        gardenPrefix + "crypto/tls",
	"crypto/cipher":     gardenPrefix + "crypto/cipher",
	"crypto/rsa":        gardenPrefix + "crypto/rsa",
	"crypto/x509":       gardenPrefix + "crypto/x509",
	"crypto/rand":       gardenPrefix + "crypto/rand",
	"archive/tar":       gardenPrefix + "archive/tar",
	"archive/zip":       gardenPrefix + "archive/zip",
	"compress/gzip":     gardenPrefix + "compress/gzip",
	"encoding/json":     gardenPrefix + "encoding/json",
	"encoding/xml":      gardenPrefix + "encoding/xml",
	"path/filepath":     gardenPrefix + "path/filepath",
	"regexp":            gardenPrefix + "regexp",
	"fmt":               gardenPrefix + "fmt",
	"log/slog":          gardenPrefix + "log/slog",
}

// BannedStdlib maps outright banned stdlib packages to remediation guidance.
var BannedStdlib = map[string]string{
	"crypto/md5":   "use crypto/sha256, crypto/sha512, or crypto/sha3",
	"crypto/sha1":  "use crypto/sha256, crypto/sha512, or crypto/sha3",
	"crypto/des":   "use crypto/aes with garden/crypto/cipher AEAD",
	"crypto/rc4":   "use crypto/aes with garden/crypto/cipher AEAD",
	"crypto/dsa":   "use crypto/ed25519 or crypto/ecdsa",
	"math/rand":    "use garden/crypto/rand for security-sensitive randomness",
	"math/rand/v2": "use garden/crypto/rand for security-sensitive randomness",
	"encoding/gob": "unsafe for untrusted input; use garden/encoding/json",
	"net/http/cgi": "unsafe RCE/env surface; do not use CGI",
	"plugin":       "unsupported dynamic code loading; banned by garden",
	"unsafe":       "bypasses sealed type guarantees",
	"reflect":      "may inspect/bypass sealed type fields; restrict to allowlisted packages",
	"log":          "use garden/log/slog for structured, sanitized logging",
}

// Analyzer is the combined gardenlint go/analysis.Analyzer.
var Analyzer = newAnalyzer()

var (
	flagAllowLegacy    bool
	flagAllowUnchecked string
)

func newAnalyzer() *analysis.Analyzer {
	a := &analysis.Analyzer{
		Name: "gardenlint",
		Doc:  "enforces garden hardened stdlib imports, prevents ~string generic constructor bypasses, and bans raw http.ResponseWriter writes",
		Run:  run,
	}
	a.Flags.BoolVar(&flagAllowLegacy, "allow-legacy", false, "allow imports of garden .../legacyconversions during migration")
	a.Flags.StringVar(&flagAllowUnchecked, "allow-unchecked", "", "comma-separated package paths allowed to import .../uncheckedconversions")
	return a
}

// NewConfiguredAnalyzer returns an Analyzer with explicit allowlist settings
// (useful for tests and programmatic callers).
func NewConfiguredAnalyzer(allowLegacy bool, allowUnchecked map[string]bool) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: "gardenlint",
		Doc:  Analyzer.Doc,
		Run: func(pass *analysis.Pass) (any, error) {
			return runWithConfig(pass, allowLegacy, allowUnchecked)
		},
	}
}

func run(pass *analysis.Pass) (any, error) {
	allowed := map[string]bool{}
	for _, p := range strings.Split(flagAllowUnchecked, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			allowed[p] = true
		}
	}
	return runWithConfig(pass, flagAllowLegacy, allowed)
}

func runWithConfig(pass *analysis.Pass, allowLegacy bool, allowUnchecked map[string]bool) (any, error) {
	pkgPath := pass.Pkg.Path()
	// Internal garden packages wrap stdlib directly and are exempt from import bans.
	isGardenCore := strings.HasPrefix(pkgPath, gardenPrefix)
	isHTTPImpl := pkgPath == gardenPrefix+"net/http" || pkgPath == gardenPrefix+"net/http/pprof"

	if !isGardenCore {
		checkImports(pass, allowLegacy, allowUnchecked)
	}
	checkGenericStringConstantBypass(pass)
	if !isHTTPImpl {
		checkResponseWriterWrites(pass)
	}
	return nil, nil
}

func checkImports(pass *analysis.Pass, allowLegacy bool, allowUnchecked map[string]bool) {
	pkgPath := pass.Pkg.Path()
	for _, file := range pass.Files {
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if repl, ok := ReplacedStdlib[path]; ok {
				pass.Reportf(imp.Pos(), "import of unhardened stdlib %q is banned; use %q instead", path, repl)
				continue
			}
			if reason, ok := BannedStdlib[path]; ok {
				pass.Reportf(imp.Pos(), "import of banned package %q: %s", path, reason)
				continue
			}
			if strings.HasPrefix(path, gardenPrefix) && strings.HasSuffix(path, "/legacyconversions") {
				if !allowLegacy {
					pass.Reportf(imp.Pos(), "import of %q is banned; upgrade to safe garden constructors or pass -allow-legacy during migration", path)
				}
				continue
			}
			if strings.HasPrefix(path, gardenPrefix) && strings.HasSuffix(path, "/uncheckedconversions") {
				if !allowUnchecked[pkgPath] {
					pass.Reportf(imp.Pos(), "import of %q requires explicit allowlisting via -allow-unchecked", path)
				}
			}
		}
	}
}

// isGardenStringConstant reports whether t is an unexported defined string type
// declared inside github.com/empijei/garden/... (e.g., sql.stringConstant).
func isGardenStringConstant(t types.Type) bool {
	named, ok := t.(*types.Named)
	if !ok {
		return false
	}
	obj := named.Obj()
	if obj == nil || obj.Pkg() == nil || obj.Exported() {
		return false
	}
	if !strings.HasPrefix(obj.Pkg().Path(), gardenPrefix) {
		return false
	}
	basic, ok := named.Underlying().(*types.Basic)
	return ok && basic.Kind() == types.String
}

func takesGardenStringConstant(fn *types.Func) bool {
	sig, ok := fn.Type().(*types.Signature)
	if !ok {
		return false
	}
	params := sig.Params()
	for i := 0; i < params.Len(); i++ {
		if isGardenStringConstant(params.At(i).Type()) {
			return true
		}
	}
	return false
}

func checkGenericStringConstantBypass(pass *analysis.Pass) {
	// 1. Check generic instantiations whose inferred type args contain a garden stringConstant.
	for id, inst := range pass.TypesInfo.Instances {
		for i := 0; i < inst.TypeArgs.Len(); i++ {
			arg := inst.TypeArgs.At(i)
			if isGardenStringConstant(arg) {
				pass.Reportf(id.Pos(), "generic instantiation %q captures unexported garden stringConstant type %s; this bypasses compile-time constant enforcement", id.Name, arg)
			}
		}
	}

	// 2. Flag any non-direct-call use of a garden safe constructor (function taking stringConstant).
	for _, file := range pass.Files {
		parentStack := make([]ast.Node, 0, 32)
		var visit func(n ast.Node) bool
		visit = func(n ast.Node) bool {
			if n == nil {
				if len(parentStack) > 0 {
					parentStack = parentStack[:len(parentStack)-1]
				}
				return false
			}
			var parent ast.Node
			if len(parentStack) > 0 {
				parent = parentStack[len(parentStack)-1]
			}
			parentStack = append(parentStack, n)

			switch expr := n.(type) {
			case *ast.SelectorExpr:
				if obj, ok := pass.TypesInfo.Uses[expr.Sel].(*types.Func); ok && takesGardenStringConstant(obj) {
					if !isDirectCallFun(expr, parent, parentStack) {
						pass.Reportf(expr.Pos(), "safe constructor %s.%s must be called directly with a compile-time constant; passing or storing it as a function value can bypass stringConstant checks via ~string generics", obj.Pkg().Name(), obj.Name())
					}
				}
			case *ast.Ident:
				// Catch bare identifier references (e.g. dot-imported constructors or inside garden package).
				if sel, isSel := parent.(*ast.SelectorExpr); isSel && sel.Sel == expr {
					break
				}
				if obj, ok := pass.TypesInfo.Uses[expr].(*types.Func); ok && takesGardenStringConstant(obj) {
					if !isDirectCallFun(expr, parent, parentStack) {
						pass.Reportf(expr.Pos(), "safe constructor %s must be called directly with a compile-time constant; passing or storing it as a function value can bypass stringConstant checks via ~string generics", obj.Name())
					}
				}
			}
			return true
		}
		ast.Inspect(file, visit)
	}
}

func isDirectCallFun(expr ast.Expr, parent ast.Node, stack []ast.Node) bool {
	if call, ok := parent.(*ast.CallExpr); ok && call.Fun == expr {
		return true
	}
	// Allow parenthesized direct call: (sql.New)("SELECT 1").
	if p, ok := parent.(*ast.ParenExpr); ok && len(stack) >= 3 {
		if call, ok := stack[len(stack)-3].(*ast.CallExpr); ok && call.Fun == p {
			return true
		}
	}
	return false
}

func isResponseWriter(t types.Type) bool {
	if t == nil {
		return false
	}
	// Check exact method set of net/http.ResponseWriter:
	// Header() http.Header, Write([]byte) (int, error), WriteHeader(int).
	hasHeader, hasWrite, hasWriteHeader := false, false, false
	mset := types.NewMethodSet(t)
	if mset.Len() == 0 {
		if _, isPtr := t.(*types.Pointer); !isPtr {
			mset = types.NewMethodSet(types.NewPointer(t))
		}
	}
	for i := 0; i < mset.Len(); i++ {
		fn, ok := mset.At(i).Obj().(*types.Func)
		if !ok {
			continue
		}
		sig, ok := fn.Type().(*types.Signature)
		if !ok {
			continue
		}
		switch fn.Name() {
		case "Header":
			if sig.Params().Len() == 0 && sig.Results().Len() == 1 {
				if named, ok := sig.Results().At(0).Type().(*types.Named); ok && named.Obj() != nil && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "net/http" && named.Obj().Name() == "Header" {
					hasHeader = true
				}
			}
		case "Write":
			if sig.Params().Len() == 1 && sig.Results().Len() == 2 {
				sl, ok := sig.Params().At(0).Type().(*types.Slice)
				if ok && isBasic(sl.Elem(), types.Byte) && isBasic(sig.Results().At(0).Type(), types.Int) && isErrorType(sig.Results().At(1).Type()) {
					hasWrite = true
				}
			}
		case "WriteHeader":
			if sig.Params().Len() == 1 && sig.Results().Len() == 0 && isBasic(sig.Params().At(0).Type(), types.Int) {
				hasWriteHeader = true
			}
		}
	}
	return hasHeader && hasWrite && hasWriteHeader
}

func isBasic(t types.Type, kind types.BasicKind) bool {
	b, ok := t.(*types.Basic)
	return ok && b.Kind() == kind
}

func isErrorType(t types.Type) bool {
	return types.Identical(t, types.Universe.Lookup("error").Type())
}

func isWriterLike(t types.Type) bool {
	named, ok := t.(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return false
	}
	p := named.Obj().Pkg().Path()
	n := named.Obj().Name()
	return p == "io" && (n == "Writer" || n == "StringWriter" || n == "WriteCloser" || n == "ReadWriter" || n == "ReadWriteCloser")
}

func isAllowedResponseWriterCallee(fn *types.Func) bool {
	if fn == nil || fn.Pkg() == nil {
		return false
	}
	p := fn.Pkg().Path()
	if p == gardenPrefix+"net/http" {
		switch fn.Name() {
		case "WriteHTML", "WriteTemplate", "WriteNamedTemplate", "WriteJSON", "WriteText", "WriteNoContent", "ServeSafeFile", "ServeSafeFileFromRoot", "Error", "Redirect", "SetSecureCookie":
			return true
		}
	}
	if p == "net/http" && fn.Name() == "NewResponseController" {
		return true
	}
	return false
}

func checkResponseWriterWrites(pass *analysis.Pass) {
	for _, file := range pass.Files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				// 1. Direct w.Write(...) or w.WriteString(...) on a ResponseWriter.
				if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
					if sel.Sel.Name == "Write" || sel.Sel.Name == "WriteString" {
						if tv, ok := pass.TypesInfo.Types[sel.X]; ok && isResponseWriter(tv.Type) {
							pass.Reportf(node.Pos(), "direct %s call on http.ResponseWriter is banned; use garden/net/http WriteHTML, WriteTemplate, WriteJSON, WriteText, WriteNoContent, ServeSafeFile, or Error", sel.Sel.Name)
						}
					}
				}
				// 2. Passing ResponseWriter into io.Writer / io.StringWriter parameter (fmt.Fprintf, io.WriteString, io.Copy, json.NewEncoder, ...).
				var callee *types.Func
				switch fun := node.Fun.(type) {
				case *ast.SelectorExpr:
					callee, _ = pass.TypesInfo.Uses[fun.Sel].(*types.Func)
				case *ast.Ident:
					callee, _ = pass.TypesInfo.Uses[fun].(*types.Func)
				}
				if isAllowedResponseWriterCallee(callee) {
					return true
				}
				funTV, ok := pass.TypesInfo.Types[node.Fun]
				if !ok {
					return true
				}
				sig, ok := funTV.Type.(*types.Signature)
				if !ok {
					return true
				}
				params := sig.Params()
				for i, arg := range node.Args {
					if i >= params.Len() {
						break
					}
					pt := params.At(i).Type()
					if !isWriterLike(pt) {
						continue
					}
					if tv, ok := pass.TypesInfo.Types[arg]; ok && isResponseWriter(tv.Type) {
						calleeName := "function"
						if callee != nil {
							calleeName = fmt.Sprintf("%s.%s", callee.Pkg().Name(), callee.Name())
						}
						pass.Reportf(arg.Pos(), "passing http.ResponseWriter to %s as %s is banned; use garden/net/http safe response helpers", calleeName, pt)
					}
				}
			case *ast.AssignStmt:
				for i := 0; i < len(node.Lhs) && i < len(node.Rhs); i++ {
					ltv, lok := pass.TypesInfo.Types[node.Lhs[i]]
					rtv, rok := pass.TypesInfo.Types[node.Rhs[i]]
					if lok && rok && isWriterLike(ltv.Type) && isResponseWriter(rtv.Type) {
						pass.Reportf(node.Rhs[i].Pos(), "widening http.ResponseWriter to %s is banned; use garden/net/http safe response helpers", ltv.Type)
					}
				}
			case *ast.ValueSpec:
				if node.Type == nil {
					return true
				}
				ltv, lok := pass.TypesInfo.Types[node.Type]
				if !lok || !isWriterLike(ltv.Type) {
					return true
				}
				for _, val := range node.Values {
					if rtv, rok := pass.TypesInfo.Types[val]; rok && isResponseWriter(rtv.Type) {
						pass.Reportf(val.Pos(), "widening http.ResponseWriter to %s is banned; use garden/net/http safe response helpers", ltv.Type)
					}
				}
			}
			return true
		})
	}
}
