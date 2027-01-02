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
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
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
	"compress/zlib":     gardenPrefix + "compress/zlib",
	"compress/flate":    gardenPrefix + "compress/flate",
	"encoding/csv":      gardenPrefix + "encoding/csv",
	"encoding/json":     gardenPrefix + "encoding/json",
	"encoding/xml":      gardenPrefix + "encoding/xml",
	"mime/multipart":    gardenPrefix + "mime/multipart",
	"net/mail":          gardenPrefix + "net/mail",
	"net/smtp":          gardenPrefix + "net/smtp",
	"path/filepath":     gardenPrefix + "path/filepath",
	"regexp":            gardenPrefix + "regexp",
	"fmt":               gardenPrefix + "fmt",
	"flag":              gardenPrefix + "flag",
	"log/slog":          gardenPrefix + "log/slog",
}

// BannedStdlib maps outright banned stdlib packages to remediation guidance.
var BannedStdlib = map[string]string{
	"crypto/md5":     "use crypto/sha256, crypto/sha512, or crypto/sha3",
	"crypto/sha1":    "use crypto/sha256, crypto/sha512, or crypto/sha3",
	"crypto/des":     "use crypto/aes with garden/crypto/cipher AEAD",
	"crypto/rc4":     "use crypto/aes with garden/crypto/cipher AEAD",
	"crypto/dsa":     "use crypto/ed25519 or crypto/ecdsa",
	"math/rand":      "use garden/crypto/rand for security-sensitive randomness",
	"math/rand/v2":   "use garden/crypto/rand for security-sensitive randomness",
	"encoding/gob":   "unsafe for untrusted input; use garden/encoding/json",
	"net/http/cgi":   "unsafe RCE/env surface; do not use CGI",
	"net/http/fcgi":  "unsafe FastCGI surface; use garden/net/http",
	"net/rpc":        "uses encoding/gob by default; use garden/net/http with garden/encoding/json",
	"io/ioutil":      "deprecated and bypasses garden/os confinement; use garden/os and io",
	"syscall":        "bypasses garden/os, garden/os/exec, and garden/net confinement",
	"C":              "cgo bypasses Go type safety and garden confinement",
	"compress/bzip2": "unbounded decompression; use garden/compress/gzip or wrap with io.LimitReader",
	"compress/lzw":   "unbounded decompression; use garden/compress/gzip or wrap with io.LimitReader",
	"plugin":         "unsupported dynamic code loading; banned by garden",
	"unsafe":         "bypasses sealed type guarantees",
	"reflect":        "may inspect/bypass sealed type fields; restrict to allowlisted packages",
	"log":            "use garden/log/slog for structured, sanitized logging",
}

// Analyzer is the combined gardenlint go/analysis.Analyzer.
var Analyzer = newAnalyzer()

var (
	flagAllowLegacy    bool
	flagAllowUnchecked string
	flagAllowStdlib    string
	flagBaseline       string
	flagDiffRef        string
	flagCheckTests     bool
)

// Options configures a gardenlint Analyzer instance.
type Options struct {
	AllowLegacy    bool
	AllowUnchecked map[string]bool
	AllowStdlib    StdlibAllowlist
	Baseline       *Baseline
	CheckTests     bool
	// DiffAddedLines maps normalized slash-separated file paths (relative or
	// suffix-matched) to line numbers added/modified in a git diff. Any
	// legacyconversions or uncheckedconversions usage on these lines is flagged.
	DiffAddedLines map[string]map[int]bool
}

// StdlibAllowlist maps global or per-package stdlib exemptions.
type StdlibAllowlist struct {
	Global map[string]bool
	ByPkg  map[string]map[string]bool
}

// ParseAllowStdlib parses a comma-separated list of exemptions:
//   - "math/rand/v2" (global allow)
//   - "example.com/app/adapter=database/sql|reflect" (per-package allow)
func ParseAllowStdlib(spec string) StdlibAllowlist {
	al := StdlibAllowlist{
		Global: map[string]bool{},
		ByPkg:  map[string]map[string]bool{},
	}
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if pkg, libs, ok := strings.Cut(item, "="); ok {
			pkg = strings.TrimSpace(pkg)
			if pkg == "" {
				continue
			}
			if al.ByPkg[pkg] == nil {
				al.ByPkg[pkg] = map[string]bool{}
			}
			for _, lib := range strings.Split(libs, "|") {
				lib = strings.TrimSpace(lib)
				if lib != "" {
					al.ByPkg[pkg][lib] = true
				}
			}
		} else {
			al.Global[item] = true
		}
	}
	return al
}

func (al StdlibAllowlist) allows(pkgPath, stdlibPath string) bool {
	if al.Global[stdlibPath] {
		return true
	}
	if libs := al.ByPkg[pkgPath]; libs != nil && libs[stdlibPath] {
		return true
	}
	for pattern, libs := range al.ByPkg {
		if strings.HasSuffix(pattern, "/*") {
			prefix := strings.TrimSuffix(pattern, "*")
			if strings.HasPrefix(pkgPath, prefix) && libs[stdlibPath] {
				return true
			}
		}
	}
	return false
}

// BaselineEntry mirrors gardenmigrate.Entry for .garden-baseline.json ratchets.
type BaselineEntry struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Kind     string `json:"kind"`
	Package  string `json:"package"`
	Function string `json:"function"`
}

// Baseline holds recorded escape-hatch quotas from initial adoption.
type Baseline struct {
	Entries []BaselineEntry `json:"entries"`
}

// LoadBaseline reads a .garden-baseline.json file.
func LoadBaseline(path string) (*Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, err
	}
	for i := range b.Entries {
		b.Entries[i].File = filepath.ToSlash(strings.TrimPrefix(b.Entries[i].File, "./"))
	}
	return &b, nil
}

func (b *Baseline) quotaForFile(normFile, convPkg, fnName string) int {
	if b == nil {
		return 0
	}
	count := 0
	for _, e := range b.Entries {
		if e.Package != convPkg || e.Function != fnName {
			continue
		}
		if e.File == normFile || strings.HasSuffix(normFile, "/"+e.File) {
			count++
		}
	}
	return count
}

func (b *Baseline) hasFilePkg(normFile, convPkg string) bool {
	if b == nil {
		return false
	}
	for _, e := range b.Entries {
		if e.Package != convPkg {
			continue
		}
		if e.File == normFile || strings.HasSuffix(normFile, "/"+e.File) {
			return true
		}
	}
	return false
}

func newAnalyzer() *analysis.Analyzer {
	a := &analysis.Analyzer{
		Name: "gardenlint",
		Doc:  "enforces garden hardened stdlib imports, prevents ~string generic constructor bypasses, bans raw http.ResponseWriter writes, and ratchets escape hatches",
		Run:  run,
	}
	a.Flags.BoolVar(&flagAllowLegacy, "allow-legacy", false, "allow imports of garden .../legacyconversions during migration")
	a.Flags.StringVar(&flagAllowUnchecked, "allow-unchecked", "", "comma-separated package paths allowed to import .../uncheckedconversions")
	a.Flags.StringVar(&flagAllowStdlib, "allow-stdlib", "", "comma-separated global stdlib names or pkgPath=stdlib1|stdlib2 allowlist rules")
	a.Flags.StringVar(&flagBaseline, "baseline", "", "path to .garden-baseline.json ratchet file produced by gardenmigrate burndown -write-baseline")
	a.Flags.StringVar(&flagDiffRef, "git-diff", "", "git ref/range (e.g. origin/main...HEAD) to flag newly added legacyconversions/uncheckedconversions lines")
	a.Flags.BoolVar(&flagCheckTests, "check-tests", false, "also enforce gardenlint rules on *_test.go files")
	return a
}

// NewConfiguredAnalyzer returns an Analyzer with explicit allowlist settings
// (useful for tests and programmatic callers).
func NewConfiguredAnalyzer(allowLegacy bool, allowUnchecked map[string]bool) *analysis.Analyzer {
	return NewConfiguredAnalyzerWithOptions(Options{
		AllowLegacy:    allowLegacy,
		AllowUnchecked: allowUnchecked,
	})
}

// NewConfiguredAnalyzerWithOptions returns an Analyzer configured via opts.
func NewConfiguredAnalyzerWithOptions(opts Options) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: "gardenlint",
		Doc:  Analyzer.Doc,
		Run: func(pass *analysis.Pass) (any, error) {
			return runWithOptions(pass, opts)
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
	var baseline *Baseline
	if strings.TrimSpace(flagBaseline) != "" {
		b, err := LoadBaseline(strings.TrimSpace(flagBaseline))
		if err != nil {
			return nil, fmt.Errorf("gardenlint: load baseline %q: %w", flagBaseline, err)
		}
		baseline = b
	}
	var diffLines map[string]map[int]bool
	if ref := strings.TrimSpace(flagDiffRef); ref != "" {
		dl, err := LoadGitDiffAddedLines("", ref)
		if err != nil {
			return nil, fmt.Errorf("gardenlint: load git diff %q: %w", ref, err)
		}
		diffLines = dl
	}
	return runWithOptions(pass, Options{
		AllowLegacy:    flagAllowLegacy,
		AllowUnchecked: allowed,
		AllowStdlib:    ParseAllowStdlib(flagAllowStdlib),
		Baseline:       baseline,
		CheckTests:     flagCheckTests,
		DiffAddedLines: diffLines,
	})
}

// LoadGitDiffAddedLines runs `git diff -U0 <ref> -- *.go` and returns a map of
// normalized file path -> set of added/modified 1-based line numbers.
func LoadGitDiffAddedLines(dir, ref string) (map[string]map[int]bool, error) {
	cmd := exec.Command("git", "diff", "-U0", ref, "--", "*.go")
	if dir != "" {
		cmd.Dir = dir
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return ParseUnifiedDiffAddedLines(out), nil
}

// ParseUnifiedDiffAddedLines parses unified diff output (-U0 or standard) and
// returns a map of slash-separated file path -> set of added 1-based line numbers.
func ParseUnifiedDiffAddedLines(diff []byte) map[string]map[int]bool {
	res := map[string]map[int]bool{}
	sc := bufio.NewScanner(bytes.NewReader(diff))
	var curFile string
	var curLine int
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "+++ b/") {
			curFile = filepath.ToSlash(strings.TrimPrefix(line, "+++ b/"))
			if res[curFile] == nil {
				res[curFile] = map[int]bool{}
			}
			continue
		}
		if strings.HasPrefix(line, "@@ ") {
			// Parse "+start[,count]"
			idx := strings.Index(line, "+")
			if idx < 0 {
				continue
			}
			rest := line[idx+1:]
			if sp := strings.IndexAny(rest, ", "); sp >= 0 {
				rest = rest[:sp]
			}
			n, err := strconv.Atoi(rest)
			if err == nil {
				curLine = n
			}
			continue
		}
		if curFile == "" {
			continue
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			res[curFile][curLine] = true
			curLine++
		} else if !strings.HasPrefix(line, "-") {
			curLine++
		}
	}
	return res
}

func isLineInDiff(diffLines map[string]map[int]bool, normFile string, line int) bool {
	if len(diffLines) == 0 {
		return false
	}
	for f, lines := range diffLines {
		if (f == normFile || strings.HasSuffix(normFile, "/"+f)) && lines[line] {
			return true
		}
	}
	return false
}

func isTestFile(pass *analysis.Pass, pos token.Pos) bool {
	name := pass.Fset.Position(pos).Filename
	return strings.HasSuffix(name, "_test.go")
}

func isGeneratedTestMain(pass *analysis.Pass, pos token.Pos) bool {
	name := pass.Fset.Position(pos).Filename
	return name != "" && !strings.HasSuffix(name, ".go")
}

func runWithOptions(pass *analysis.Pass, opts Options) (any, error) {
	pkgPath := pass.Pkg.Path()
	// Internal garden packages wrap stdlib directly and are exempt from import bans.
	isGardenCore := strings.HasPrefix(pkgPath, gardenPrefix)
	isHTTPImpl := pkgPath == gardenPrefix+"net/http" || pkgPath == gardenPrefix+"net/http/pprof"

	filtered := make([]*ast.File, 0, len(pass.Files))
	for _, f := range pass.Files {
		if isGeneratedTestMain(pass, f.Pos()) {
			continue
		}
		if !opts.CheckTests && isTestFile(pass, f.Pos()) {
			continue
		}
		filtered = append(filtered, f)
	}
	files := filtered

	if !isGardenCore {
		checkImportsAndBaseline(pass, files, opts)
		checkLinknameDirectives(pass, files)
	}
	checkGenericStringConstantBypass(pass, files, opts)
	if !isHTTPImpl {
		checkResponseWriterWrites(pass, files)
	}
	return nil, nil
}

func checkLinknameDirectives(pass *analysis.Pass, files []*ast.File) {
	for _, file := range files {
		for _, cg := range file.Comments {
			for _, c := range cg.List {
				if strings.HasPrefix(c.Text, "//go:linkname") {
					pass.Reportf(c.Pos(), "//go:linkname directive is banned; it can bypass garden sealed types and internal/raw boundaries")
				}
			}
		}
	}
}

func safeAlternativeHint(convPkg string) string {
	switch {
	case strings.Contains(convPkg, "/database/sql/"):
		return "use parameterized sql.New(\"...\") with sql.Concat/sql.Join"
	case strings.Contains(convPkg, "/os/exec/"):
		return "use exec.NewCommand(\"...\") or a constant switch allowlist"
	case strings.Contains(convPkg, "/os/"):
		return "use os.OpenRoot(os.PathFromConstant(...)) or os.PathFromConstant/EnvValueFromConstant"
	case strings.Contains(convPkg, "/net/url/"):
		return "use url.FromConstant, url.SanitizeRelativePath, url.ParseHTTPS, or url.ResourceWithPathSegments"
	case strings.Contains(convPkg, "/html/template/"):
		return "use template.HTMLFromConstant, template.HTMLEscape, or template.TemplateFromConstant/ParseFS"
	case strings.Contains(convPkg, "/text/template/"):
		return "use template.TemplateFromConstant or template.ParseFS"
	case strings.Contains(convPkg, "/regexp/"):
		return "use regexp.FromConstant or regexp.FromLiteral"
	default:
		return "refactor to safe-by-construction garden constructors"
	}
}

func checkImportsAndBaseline(pass *analysis.Pass, files []*ast.File, opts Options) {
	pkgPath := pass.Pkg.Path()
	for _, file := range files {
		normFile := filepath.ToSlash(pass.Fset.Position(file.Pos()).Filename)
		convAliases := map[string]string{} // local alias -> full conversion import path
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if repl, ok := ReplacedStdlib[path]; ok {
				if !opts.AllowStdlib.allows(pkgPath, path) {
					pass.Reportf(imp.Pos(), "import of unhardened stdlib %q is banned; use %q instead", path, repl)
				}
				continue
			}
			if reason, ok := BannedStdlib[path]; ok {
				if !opts.AllowStdlib.allows(pkgPath, path) {
					pass.Reportf(imp.Pos(), "import of banned package %q: %s", path, reason)
				}
				continue
			}
			isLegacy := strings.HasPrefix(path, gardenPrefix) && strings.HasSuffix(path, "/legacyconversions")
			isUnchecked := strings.HasPrefix(path, gardenPrefix) && strings.HasSuffix(path, "/uncheckedconversions")
			if isLegacy || isUnchecked {
				alias := filepath.Base(path)
				if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
					alias = imp.Name.Name
				}
				convAliases[alias] = path
				if isLegacy {
					if !opts.AllowLegacy && !opts.Baseline.hasFilePkg(normFile, path) {
						pass.Reportf(imp.Pos(), "import of %q is banned; never add legacyconversions to fix a compile error—%s (or pass -allow-legacy during initial migration)", path, safeAlternativeHint(path))
					}
				} else if isUnchecked {
					if !opts.AllowUnchecked[pkgPath] && !opts.Baseline.hasFilePkg(normFile, path) {
						pass.Reportf(imp.Pos(), "import of %q requires explicit security review and -allow-unchecked allowlisting; %s instead if possible", path, safeAlternativeHint(path))
					}
				}
			}
		}

		// When a baseline or git diff is configured, enforce per-(file, package, function)
		// call quotas and flag any newly added escape-hatch calls on diff-added lines.
		if (opts.Baseline != nil || len(opts.DiffAddedLines) > 0) && len(convAliases) > 0 {
			seen := map[string]int{}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				convPkg, ok := convAliases[id.Name]
				if !ok {
					return true
				}
				pos := pass.Fset.Position(call.Pos())
				if isLineInDiff(opts.DiffAddedLines, normFile, pos.Line) {
					pass.Reportf(call.Pos(), "newly added escape-hatch call %s.%s in diff; never introduce new legacyconversions/uncheckedconversions post-adoption—%s", filepath.Base(convPkg), sel.Sel.Name, safeAlternativeHint(convPkg))
					return true
				}
				if opts.Baseline != nil {
					key := convPkg + "." + sel.Sel.Name
					seen[key]++
					quota := opts.Baseline.quotaForFile(normFile, convPkg, sel.Sel.Name)
					if seen[key] > quota {
						pass.Reportf(call.Pos(), "new escape-hatch call %s.%s exceeds baseline quota (%d/%d); %s instead of adding new legacyconversions/uncheckedconversions", filepath.Base(convPkg), sel.Sel.Name, seen[key], quota, safeAlternativeHint(convPkg))
					}
				}
				return true
			})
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

func checkGenericStringConstantBypass(pass *analysis.Pass, files []*ast.File, opts Options) {
	// 1. Check generic instantiations whose inferred type args contain a garden stringConstant.
	for id, inst := range pass.TypesInfo.Instances {
		if !opts.CheckTests && isTestFile(pass, id.Pos()) {
			continue
		}
		for i := 0; i < inst.TypeArgs.Len(); i++ {
			arg := inst.TypeArgs.At(i)
			if isGardenStringConstant(arg) {
				pass.Reportf(id.Pos(), "generic instantiation %q captures unexported garden stringConstant type %s; this bypasses compile-time constant enforcement", id.Name, arg)
			}
		}
	}

	// 2. Flag any non-direct-call use of a garden safe constructor (function taking stringConstant).
	for _, file := range files {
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
	if t == nil || isResponseWriter(t) {
		return false
	}
	if named, ok := t.(*types.Named); ok && named.Obj() != nil && named.Obj().Pkg() != nil {
		p := named.Obj().Pkg().Path()
		n := named.Obj().Name()
		if p == "io" && (n == "Writer" || n == "StringWriter" || n == "WriteCloser" || n == "ReadWriter" || n == "ReadWriteCloser") {
			return true
		}
	}
	// Also catch unnamed or custom writer interfaces: interface { Write([]byte) (int, error) }
	// or interface { WriteString(string) (int, error) }.
	iface, ok := t.Underlying().(*types.Interface)
	if !ok || iface.NumMethods() == 0 {
		return false
	}
	for i := 0; i < iface.NumMethods(); i++ {
		m := iface.Method(i)
		sig, ok := m.Type().(*types.Signature)
		if !ok {
			continue
		}
		if m.Name() == "Write" && sig.Params().Len() == 1 && sig.Results().Len() == 2 {
			if sl, ok := sig.Params().At(0).Type().(*types.Slice); ok && isBasic(sl.Elem(), types.Byte) && isBasic(sig.Results().At(0).Type(), types.Int) && isErrorType(sig.Results().At(1).Type()) {
				return true
			}
		}
		if m.Name() == "WriteString" && sig.Params().Len() == 1 && sig.Results().Len() == 2 {
			if isBasic(sig.Params().At(0).Type(), types.String) && isBasic(sig.Results().At(0).Type(), types.Int) && isErrorType(sig.Results().At(1).Type()) {
				return true
			}
		}
	}
	return false
}

func isAllowedResponseWriterCallee(fn *types.Func) bool {
	if fn == nil || fn.Pkg() == nil {
		return false
	}
	p := fn.Pkg().Path()
	if p == gardenPrefix+"net/http" {
		switch fn.Name() {
		case "WriteHTML", "WriteTemplate", "WriteNamedTemplate", "WriteJSON", "WriteText", "WriteNoContent", "WriteBytes", "Stream", "WriteDownload", "ServeContent", "ServeSafeFile", "ServeSafeFileFromRoot", "Error", "Redirect", "RedirectSameOrigin", "RedirectAllowlistedHost", "SetSecureCookie", "SetOriginScopedCookie":
			return true
		}
	}
	if p == "net/http" && fn.Name() == "NewResponseController" {
		return true
	}
	return false
}

func checkResponseWriterWrites(pass *analysis.Pass, files []*ast.File) {
	for _, file := range files {
		var funcResultStack []*types.Tuple
		var visit func(n ast.Node) bool
		visit = func(n ast.Node) bool {
			if n == nil {
				return false
			}
			switch node := n.(type) {
			case *ast.FuncDecl:
				var results *types.Tuple
				if obj, ok := pass.TypesInfo.Defs[node.Name].(*types.Func); ok {
					if sig, ok := obj.Type().(*types.Signature); ok {
						results = sig.Results()
					}
				}
				funcResultStack = append(funcResultStack, results)
				if node.Body != nil {
					ast.Inspect(node.Body, visit)
				}
				funcResultStack = funcResultStack[:len(funcResultStack)-1]
				return false
			case *ast.FuncLit:
				var results *types.Tuple
				if tv, ok := pass.TypesInfo.Types[node.Type]; ok {
					if sig, ok := tv.Type.(*types.Signature); ok {
						results = sig.Results()
					}
				}
				funcResultStack = append(funcResultStack, results)
				if node.Body != nil {
					ast.Inspect(node.Body, visit)
				}
				funcResultStack = funcResultStack[:len(funcResultStack)-1]
				return false
			case *ast.SelectorExpr:
				// Catch both direct calls (w.Write(...)) AND method values (fn := w.Write).
				if node.Sel.Name == "Write" || node.Sel.Name == "WriteString" {
					if tv, ok := pass.TypesInfo.Types[node.X]; ok && isResponseWriter(tv.Type) {
						pass.Reportf(node.Pos(), "direct %s call on http.ResponseWriter is banned; use garden/net/http WriteHTML, WriteTemplate, WriteJSON, WriteText, WriteNoContent, ServeSafeFile, or Error", node.Sel.Name)
					}
				}
			case *ast.CallExpr:
				// Explicit type conversion: io.Writer(w)
				if funTV, ok := pass.TypesInfo.Types[node.Fun]; ok && funTV.IsType() {
					if isWriterLike(funTV.Type) && len(node.Args) == 1 {
						if argTV, ok := pass.TypesInfo.Types[node.Args[0]]; ok && isResponseWriter(argTV.Type) {
							pass.Reportf(node.Pos(), "converting http.ResponseWriter to %s is banned; use garden/net/http safe response helpers", funTV.Type)
						}
					}
					return true
				}
				// Passing ResponseWriter into io.Writer / custom writer parameter (including variadic ...io.Writer like io.MultiWriter).
				var callee *types.Func
				switch fun := node.Fun.(type) {
				case *ast.SelectorExpr:
					callee, _ = pass.TypesInfo.Uses[fun.Sel].(*types.Func)
				case *ast.Ident:
					callee, _ = pass.TypesInfo.Uses[fun].(*types.Func)
				}
				if callee != nil && callee.Pkg() != nil && callee.Pkg().Path() == "net/http" && callee.Name() == "ServeContent" {
					pass.Reportf(node.Pos(), "calling stdlib net/http.ServeContent is banned; use garden/net/http.ServeContent or ServeSafeFileFromRoot to enforce safe media types and nosniff")
					return true
				}
				if callee != nil && callee.Pkg() != nil && (callee.Pkg().Path() == gardenPrefix+"net/http" || callee.Pkg().Path() == "net/http") && callee.Name() == "SetCookie" {
					pass.Reportf(node.Pos(), "SetCookie does not enforce Secure/HttpOnly/SameSite attributes; prefer SetSecureCookie or SetOriginScopedCookie (OSID)")
					return true
				}
				if isAllowedResponseWriterCallee(callee) {
					if callee != nil && callee.Pkg() != nil && callee.Pkg().Path() == gardenPrefix+"net/http" && callee.Name() == "SetSecureCookie" && len(node.Args) >= 2 {
						checkCookieDomainArg(pass, node.Args[1])
					}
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
					var pt types.Type
					if sig.Variadic() && i >= params.Len()-1 {
						if sl, ok := params.At(params.Len() - 1).Type().(*types.Slice); ok {
							pt = sl.Elem()
						}
					} else if i < params.Len() {
						pt = params.At(i).Type()
					}
					if pt == nil || !isWriterLike(pt) {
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
			case *ast.ReturnStmt:
				if len(funcResultStack) == 0 {
					return true
				}
				results := funcResultStack[len(funcResultStack)-1]
				if results == nil {
					return true
				}
				for i, expr := range node.Results {
					if i >= results.Len() {
						break
					}
					rt := results.At(i).Type()
					if !isWriterLike(rt) {
						continue
					}
					if etv, ok := pass.TypesInfo.Types[expr]; ok && isResponseWriter(etv.Type) {
						pass.Reportf(expr.Pos(), "returning http.ResponseWriter as %s is banned; use garden/net/http safe response helpers", rt)
					}
				}
			case *ast.CompositeLit:
				litTV, ok := pass.TypesInfo.Types[node]
				if !ok {
					return true
				}
				switch u := litTV.Type.Underlying().(type) {
				case *types.Slice:
					if isWriterLike(u.Elem()) {
						for _, elt := range node.Elts {
							if kv, ok := elt.(*ast.KeyValueExpr); ok {
								elt = kv.Value
							}
							if etv, ok := pass.TypesInfo.Types[elt]; ok && isResponseWriter(etv.Type) {
								pass.Reportf(elt.Pos(), "widening http.ResponseWriter into %s is banned; use garden/net/http safe response helpers", litTV.Type)
							}
						}
					}
				case *types.Array:
					if isWriterLike(u.Elem()) {
						for _, elt := range node.Elts {
							if kv, ok := elt.(*ast.KeyValueExpr); ok {
								elt = kv.Value
							}
							if etv, ok := pass.TypesInfo.Types[elt]; ok && isResponseWriter(etv.Type) {
								pass.Reportf(elt.Pos(), "widening http.ResponseWriter into %s is banned; use garden/net/http safe response helpers", litTV.Type)
							}
						}
					}
				case *types.Map:
					if isWriterLike(u.Elem()) {
						for _, elt := range node.Elts {
							if kv, ok := elt.(*ast.KeyValueExpr); ok {
								if etv, ok := pass.TypesInfo.Types[kv.Value]; ok && isResponseWriter(etv.Type) {
									pass.Reportf(kv.Value.Pos(), "widening http.ResponseWriter into %s is banned; use garden/net/http safe response helpers", litTV.Type)
								}
							}
						}
					}
				case *types.Struct:
					for idx, elt := range node.Elts {
						var fieldType types.Type
						var valExpr ast.Expr
						if kv, ok := elt.(*ast.KeyValueExpr); ok {
							if id, ok := kv.Key.(*ast.Ident); ok {
								for fi := 0; fi < u.NumFields(); fi++ {
									if u.Field(fi).Name() == id.Name {
										fieldType = u.Field(fi).Type()
										break
									}
								}
							}
							valExpr = kv.Value
						} else if idx < u.NumFields() {
							fieldType = u.Field(idx).Type()
							valExpr = elt
						}
						if fieldType != nil && isWriterLike(fieldType) && valExpr != nil {
							if etv, ok := pass.TypesInfo.Types[valExpr]; ok && isResponseWriter(etv.Type) {
								pass.Reportf(valExpr.Pos(), "widening http.ResponseWriter into struct field of type %s is banned; use garden/net/http safe response helpers", fieldType)
							}
						}
					}
				}
			}
			return true
		}
		ast.Inspect(file, visit)
	}
}

func checkCookieDomainArg(pass *analysis.Pass, arg ast.Expr) {
	if u, ok := arg.(*ast.UnaryExpr); ok {
		arg = u.X
	}
	lit, ok := arg.(*ast.CompositeLit)
	if !ok {
		return
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || key.Name != "Domain" {
			continue
		}
		bl, ok := kv.Value.(*ast.BasicLit)
		if !ok {
			continue
		}
		val, err := strconv.Unquote(bl.Value)
		if err == nil && strings.TrimSpace(val) != "" {
			pass.Reportf(kv.Pos(), "SetSecureCookie with non-empty Domain %q shares cookies across subdomains; prefer SetOriginScopedCookie with a \"__Host-\" name, Path \"/\", and empty Domain", val)
		}
	}
}
