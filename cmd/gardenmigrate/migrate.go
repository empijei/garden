// Package gardenmigrate provides automated ratchet migration tooling for
// adopting github.com/empijei/garden:
//   - Rewrite converts stdlib imports to garden equivalents, wrapping string
//     literals in safe constructors and dynamic expressions in legacyconversions.
//   - Burndown inventories remaining legacyconversions and uncheckedconversions
//     usages to track incremental upgrades toward fully safe-by-construction code.
package gardenmigrate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
)

const gardenPrefix = "github.com/empijei/garden/"

// Entry records a single escape-hatch usage found by Burndown.
type Entry struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Kind     string `json:"kind"` // "legacy" or "unchecked"
	Package  string `json:"package"`
	Function string `json:"function"`
}

// Report summarizes escape-hatch debt across a directory tree.
type Report struct {
	LegacyCount    int            `json:"legacy_count"`
	UncheckedCount int            `json:"unchecked_count"`
	ByPackage      map[string]int `json:"by_package"`
	Entries        []Entry        `json:"entries"`
}

// Burndown scans Go files under root for garden .../legacyconversions and
// .../uncheckedconversions usages.
func Burndown(root string) (*Report, error) {
	rep := &Report{ByPackage: map[string]int{}}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		file, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		aliases := map[string]struct {
			kind string
			pkg  string
		}{}
		dotImports := []struct {
			kind string
			pkg  string
		}{}
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if !strings.HasPrefix(path, gardenPrefix) {
				continue
			}
			var kind string
			if strings.HasSuffix(path, "/legacyconversions") {
				kind = "legacy"
			} else if strings.HasSuffix(path, "/uncheckedconversions") {
				kind = "unchecked"
			} else {
				continue
			}
			if imp.Name != nil && imp.Name.Name == "." {
				dotImports = append(dotImports, struct {
					kind string
					pkg  string
				}{kind: kind, pkg: path})
				continue
			}
			name := filepath.Base(path)
			if imp.Name != nil && imp.Name.Name != "_" {
				name = imp.Name.Name
			}
			aliases[name] = struct {
				kind string
				pkg  string
			}{kind: kind, pkg: path}
		}
		if len(aliases) == 0 && len(dotImports) == 0 {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		record := func(pos token.Position, kind, pkg, fn string) {
			rep.Entries = append(rep.Entries, Entry{
				File:     filepath.ToSlash(rel),
				Line:     pos.Line,
				Kind:     kind,
				Package:  pkg,
				Function: fn,
			})
			rep.ByPackage[pkg]++
			if kind == "legacy" {
				rep.LegacyCount++
			} else {
				rep.UncheckedCount++
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				// Matches both direct calls (legacy.RiskilyAssume(...)) and
				// function-value references (fn := legacy.RiskilyAssume).
				id, ok := node.X.(*ast.Ident)
				if !ok {
					return true
				}
				info, ok := aliases[id.Name]
				if !ok {
					return true
				}
				record(fset.Position(node.Pos()), info.kind, info.pkg, node.Sel.Name)
			case *ast.Ident:
				if len(dotImports) == 0 {
					return true
				}
				if strings.HasPrefix(node.Name, "RiskilyAssume") || strings.Contains(node.Name, "FromStringKnownToSatisfyTypeContract") {
					for _, di := range dotImports {
						if (di.kind == "legacy" && strings.HasPrefix(node.Name, "RiskilyAssume")) ||
							(di.kind == "unchecked" && strings.Contains(node.Name, "FromStringKnownToSatisfyTypeContract")) {
							record(fset.Position(node.Pos()), di.kind, di.pkg, node.Name)
							break
						}
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(rep.Entries, func(i, j int) bool {
		if rep.Entries[i].File != rep.Entries[j].File {
			return rep.Entries[i].File < rep.Entries[j].File
		}
		return rep.Entries[i].Line < rep.Entries[j].Line
	})
	return rep, nil
}

// FormatText formats a burndown Report for terminal output.
func (r *Report) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "legacyconversions: %d\nuncheckedconversions: %d\n", r.LegacyCount, r.UncheckedCount)
	pkgs := make([]string, 0, len(r.ByPackage))
	for p := range r.ByPackage {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	for _, p := range pkgs {
		fmt.Fprintf(&b, "  %s: %d\n", p, r.ByPackage[p])
	}
	for _, e := range r.Entries {
		fmt.Fprintf(&b, "%s:%d [%s] %s.%s\n", e.File, e.Line, e.Kind, filepath.Base(e.Package), e.Function)
	}
	return b.String()
}

// FormatJSON formats a burndown Report as indented JSON.
func (r *Report) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

type sinkSpec struct {
	argIndex   int
	safePkg    string // alias used in file (rewritten at runtime)
	safeFunc   string
	legacyPkg  string
	legacyName string
	legacyFunc string
}

var migratableImports = map[string]string{
	"database/sql":   gardenPrefix + "database/sql",
	"os/exec":        gardenPrefix + "os/exec",
	"regexp":         gardenPrefix + "regexp",
	"os":             gardenPrefix + "os",
	"net/url":        gardenPrefix + "net/url",
	"html":           gardenPrefix + "html",
	"html/template":  gardenPrefix + "html/template",
	"text/template":  gardenPrefix + "text/template",
	"fmt":            gardenPrefix + "fmt",
	"flag":           gardenPrefix + "flag",
	"log/slog":       gardenPrefix + "log/slog",
	"encoding/csv":   gardenPrefix + "encoding/csv",
	"encoding/json":  gardenPrefix + "encoding/json",
	"encoding/xml":   gardenPrefix + "encoding/xml",
	"compress/gzip":  gardenPrefix + "compress/gzip",
	"compress/zlib":  gardenPrefix + "compress/zlib",
	"compress/flate": gardenPrefix + "compress/flate",
	"mime/multipart": gardenPrefix + "mime/multipart",
	"net/mail":       gardenPrefix + "net/mail",
	"net/http/pprof": gardenPrefix + "net/http/pprof",
	"path/filepath":  gardenPrefix + "path/filepath",
	"crypto/rand":    gardenPrefix + "crypto/rand",
}

// Rewrite migrates Go packages under dir from stdlib imports to garden
// equivalents, wrapping compile-time string constants in safe constructors and
// dynamic string expressions in legacyconversions. If write is true, files are
// updated in place. It returns the list of modified file paths.
func Rewrite(dir string, write bool) ([]string, error) {
	cfg := &packages.Config{
		Dir:  dir,
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo,
	}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, err
	}
	var modified []string
	for _, pkg := range pkgs {
		for _, file := range pkg.Syntax {
			filename := pkg.Fset.Position(file.Pos()).Filename
			if filename == "" {
				continue
			}
			changed, err := rewriteFile(pkg.Fset, pkg.TypesInfo, file)
			if err != nil {
				return nil, fmt.Errorf("rewrite %s: %w", filename, err)
			}
			if !changed {
				continue
			}
			var buf bytes.Buffer
			if err := format.Node(&buf, pkg.Fset, file); err != nil {
				return nil, fmt.Errorf("format %s: %w", filename, err)
			}
			if write {
				if err := os.WriteFile(filename, buf.Bytes(), 0o600); err != nil {
					return nil, err
				}
			}
			modified = append(modified, filename)
		}
	}
	sort.Strings(modified)
	return modified, nil
}

func isStringConstantExpr(info *types.Info, expr ast.Expr) bool {
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		return true
	}
	tv, ok := info.Types[expr]
	if !ok || tv.Value == nil {
		return false
	}
	return tv.Value.Kind() == constant.String
}

var gardenFilepathExports = map[string]bool{
	"Separator":     true,
	"ListSeparator": true,
	"Base":          true,
	"Ext":           true,
	"IsLocal":       true,
	"Clean":         true,
	"Match":         true,
	"Split":         true,
	"ToSlash":       true,
	"FromSlash":     true,
	"Localize":      true,
	"SafeRelJoin":   true,
	"WalkRoot":      true,
}

var gardenOSExports = map[string]bool{
	"File":                 true,
	"FileInfo":             true,
	"FileMode":             true,
	"DirEntry":             true,
	"PathError":            true,
	"ProcessState":         true,
	"Signal":               true,
	"Root":                 true,
	"TrustedPath":          true,
	"TrustedEnvValue":      true,
	"O_RDONLY":             true,
	"O_WRONLY":             true,
	"O_RDWR":               true,
	"O_APPEND":             true,
	"O_CREATE":             true,
	"O_EXCL":               true,
	"O_SYNC":               true,
	"O_TRUNC":              true,
	"ModeDir":              true,
	"ModeAppend":           true,
	"ModeExclusive":        true,
	"ModeTemporary":        true,
	"ModeSymlink":          true,
	"ModeDevice":           true,
	"ModeNamedPipe":        true,
	"ModeSocket":           true,
	"ModeSetuid":           true,
	"ModeSetgid":           true,
	"ModeCharDevice":       true,
	"ModeSticky":           true,
	"ModeIrregular":        true,
	"ModeType":             true,
	"ModePerm":             true,
	"DefaultFilePerm":      true,
	"DefaultDirPerm":       true,
	"Stdin":                true,
	"Stdout":               true,
	"Stderr":               true,
	"Args":                 true,
	"Interrupt":            true,
	"Kill":                 true,
	"ErrInvalid":           true,
	"ErrPermission":        true,
	"ErrExist":             true,
	"ErrNotExist":          true,
	"ErrClosed":            true,
	"ErrNoDeadline":        true,
	"Getenv":               true,
	"LookupEnv":            true,
	"Environ":              true,
	"Executable":           true,
	"Getwd":                true,
	"Getpid":               true,
	"Getppid":              true,
	"Getuid":               true,
	"Geteuid":              true,
	"Getgid":               true,
	"Getegid":              true,
	"Hostname":             true,
	"TempDir":              true,
	"UserCacheDir":         true,
	"UserConfigDir":        true,
	"UserHomeDir":          true,
	"Pipe":                 true,
	"IsExist":              true,
	"IsNotExist":           true,
	"IsPermission":         true,
	"IsTimeout":            true,
	"SameFile":             true,
	"Exit":                 true,
	"EnvValueFromConstant": true,
	"PathFromConstant":     true,
	"Setenv":               true,
	"Unsetenv":             true,
	"OpenRoot":             true,
	"OpenTempRoot":         true,
	"Open":                 true,
	"ReadFile":             true,
	"WriteFile":            true,
	"Mkdir":                true,
	"MkdirAll":             true,
	"Stat":                 true,
	"Lstat":                true,
	"DirFS":                true,
	"ReadDir":              true,
	"Create":               true,
	"OpenFile":             true,
	"Remove":               true,
	"RemoveAll":            true,
	"Rename":               true,
	"CreateTemp":           true,
	"MkdirTemp":            true,
}

func fileHasUnsupportedPkgSym(file *ast.File, alias string, allowed map[string]bool) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found {
			return false
		}
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != alias {
			return true
		}
		if !allowed[sel.Sel.Name] {
			found = true
			return false
		}
		return true
	})
	return found
}

func fileAccessesCSVStructField(info *types.Info, file *ast.File) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found {
			return false
		}
		selExpr, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		sel, ok := info.Selections[selExpr]
		if !ok || sel.Kind() != types.FieldVal {
			return true
		}
		named := derefNamed(sel.Recv())
		if named == nil || named.Obj() == nil || named.Obj().Pkg() == nil {
			return true
		}
		if named.Obj().Pkg().Path() == "encoding/csv" && (named.Obj().Name() == "Reader" || named.Obj().Name() == "Writer") {
			found = true
			return false
		}
		return true
	})
	return found
}

func fileHasDynamicFmtFormat(info *types.Info, file *ast.File, fmtAlias string) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != fmtAlias {
			return true
		}
		var fmtIdx int
		switch sel.Sel.Name {
		case "Printf", "Sprintf", "Errorf", "Scanf", "Appendf":
			fmtIdx = 0
		case "Fprintf", "Sscanf", "Fscanf":
			fmtIdx = 1
		default:
			return true
		}
		if len(call.Args) > fmtIdx && !isStringConstantExpr(info, call.Args[fmtIdx]) {
			found = true
			return false
		}
		return true
	})
	return found
}

func isRandReaderExpr(expr ast.Expr, randAlias string) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Reader" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == randAlias
}

func fileHasIncompatibleCryptoRandUsage(file *ast.File, randAlias string) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != randAlias {
			return true
		}
		if (sel.Sel.Name == "Int" || sel.Sel.Name == "Prime") && len(call.Args) >= 1 && !isRandReaderExpr(call.Args[0], randAlias) {
			found = true
			return false
		}
		return true
	})
	return found
}

func fileHasIncompatibleOSUsage(info *types.Info, file *ast.File, osAlias string) bool {
	if fileHasUnsupportedPkgSym(file, osAlias, gardenOSExports) {
		return true
	}
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != osAlias {
			return true
		}
		switch sel.Sel.Name {
		case "Setenv", "Unsetenv":
			if len(call.Args) >= 1 && !isStringConstantExpr(info, call.Args[0]) {
				found = true
				return false
			}
		case "CreateTemp", "MkdirTemp":
			if len(call.Args) >= 2 && !isStringConstantExpr(info, call.Args[1]) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func fileCallsURLParse(file *ast.File, urlAlias string) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || id.Name != urlAlias {
			return true
		}
		if sel.Sel.Name == "Parse" || sel.Sel.Name == "ParseRequestURI" {
			found = true
			return false
		}
		return true
	})
	return found
}

func rewriteFile(fset *token.FileSet, info *types.Info, file *ast.File) (bool, error) {
	// Map local import identifier -> original stdlib path.
	localToStd := map[string]string{}
	usedNames := map[string]bool{}
	existingAliasByPath := map[string]string{}
	changed := false

	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := filepath.Base(p)
		if imp.Name != nil && imp.Name.Name != "_" && imp.Name.Name != "." {
			name = imp.Name.Name
		}
		if imp.Name == nil || (imp.Name.Name != "_" && imp.Name.Name != ".") {
			usedNames[name] = true
			existingAliasByPath[p] = name
		}
		if gardenPath, ok := migratableImports[p]; ok {
			// Skip swapping stdlib imports when the file uses incompatible APIs
			// that cannot be rewritten mechanically to compile on day 1.
			switch p {
			case "net/url":
				if fileCallsURLParse(file, name) {
					continue
				}
			case "path/filepath":
				if fileHasUnsupportedPkgSym(file, name, gardenFilepathExports) {
					continue
				}
			case "encoding/csv":
				if fileAccessesCSVStructField(info, file) {
					continue
				}
			case "fmt":
				if fileHasDynamicFmtFormat(info, file, name) {
					continue
				}
			case "os":
				if fileHasIncompatibleOSUsage(info, file, name) {
					continue
				}
			case "crypto/rand":
				if fileHasIncompatibleCryptoRandUsage(file, name) {
					continue
				}
			}
			localToStd[name] = p
			imp.Path.Value = strconv.Quote(gardenPath)
			changed = true
		}
	}
	if !changed {
		return false, nil
	}

	neededImports := map[string]string{} // importPath -> alias
	allocAlias := func(importPath, preferred string) string {
		if a, ok := existingAliasByPath[importPath]; ok {
			return a
		}
		if a, ok := neededImports[importPath]; ok {
			return a
		}
		alias := preferred
		for i := 2; usedNames[alias]; i++ {
			alias = fmt.Sprintf("%s%d", preferred, i)
		}
		usedNames[alias] = true
		neededImports[importPath] = alias
		return alias
	}

	wrapExpr := func(expr ast.Expr, spec sinkSpec) ast.Expr {
		if isStringConstantExpr(info, expr) {
			return &ast.CallExpr{
				Fun: &ast.SelectorExpr{
					X:   ast.NewIdent(spec.safePkg),
					Sel: ast.NewIdent(spec.safeFunc),
				},
				Args: []ast.Expr{expr},
			}
		}
		alias := allocAlias(spec.legacyPkg, spec.legacyName)
		return &ast.CallExpr{
			Fun: &ast.SelectorExpr{
				X:   ast.NewIdent(alias),
				Sel: ast.NewIdent(spec.legacyFunc),
			},
			Args: []ast.Expr{expr},
		}
	}

	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}

		// Package-level calls: exec.Command, regexp.Compile, os.ReadFile, etc.
		if id, ok := sel.X.(*ast.Ident); ok {
			if stdPath, ok := localToStd[id.Name]; ok {
				switch stdPath {
				case "os/exec":
					if sel.Sel.Name == "Command" && len(call.Args) >= 1 {
						ctxAlias := allocAlias("context", "context")
						sel.Sel.Name = "CommandContext"
						wrappedCmd := wrapExpr(call.Args[0], sinkSpec{
							safePkg:    id.Name,
							safeFunc:   "NewCommand",
							legacyPkg:  gardenPrefix + "os/exec/legacyconversions",
							legacyName: "execlegacy",
							legacyFunc: "RiskilyAssumeTrustedCommand",
						})
						newArgs := make([]ast.Expr, 0, len(call.Args)+1)
						newArgs = append(newArgs, &ast.CallExpr{
							Fun: &ast.SelectorExpr{X: ast.NewIdent(ctxAlias), Sel: ast.NewIdent("TODO")},
						}, wrappedCmd)
						newArgs = append(newArgs, call.Args[1:]...)
						call.Args = newArgs
					} else if sel.Sel.Name == "CommandContext" && len(call.Args) >= 2 {
						call.Args[1] = wrapExpr(call.Args[1], sinkSpec{
							safePkg:    id.Name,
							safeFunc:   "NewCommand",
							legacyPkg:  gardenPrefix + "os/exec/legacyconversions",
							legacyName: "execlegacy",
							legacyFunc: "RiskilyAssumeTrustedCommand",
						})
					}
				case "regexp":
					if (sel.Sel.Name == "Compile" || sel.Sel.Name == "MustCompile" || sel.Sel.Name == "CompilePOSIX" || sel.Sel.Name == "Match" || sel.Sel.Name == "MatchString") && len(call.Args) >= 1 {
						call.Args[0] = wrapExpr(call.Args[0], sinkSpec{
							safePkg:    id.Name,
							safeFunc:   "FromConstant",
							legacyPkg:  gardenPrefix + "regexp/legacyconversions",
							legacyName: "regexplegacy",
							legacyFunc: "RiskilyAssumeTrustedRegex",
						})
					}
				case "os":
					pathSpec := sinkSpec{
						safePkg:    id.Name,
						safeFunc:   "PathFromConstant",
						legacyPkg:  gardenPrefix + "os/legacyconversions",
						legacyName: "oslegacy",
						legacyFunc: "RiskilyAssumeTrustedPath",
					}
					switch sel.Sel.Name {
					case "Open", "ReadFile", "WriteFile", "Mkdir", "MkdirAll", "Stat", "Lstat", "OpenRoot", "Create", "OpenFile", "Remove", "RemoveAll", "ReadDir", "DirFS", "CreateTemp", "MkdirTemp":
						if len(call.Args) >= 1 {
							call.Args[0] = wrapExpr(call.Args[0], pathSpec)
						}
					case "Rename":
						if len(call.Args) >= 2 {
							call.Args[0] = wrapExpr(call.Args[0], pathSpec)
							call.Args[1] = wrapExpr(call.Args[1], pathSpec)
						}
					case "Setenv":
						if len(call.Args) >= 2 {
							call.Args[1] = wrapExpr(call.Args[1], sinkSpec{
								safePkg:    id.Name,
								safeFunc:   "EnvValueFromConstant",
								legacyPkg:  gardenPrefix + "os/legacyconversions",
								legacyName: "oslegacy",
								legacyFunc: "RiskilyAssumeTrustedEnvValue",
							})
						}
					}
				case "crypto/rand":
					if (sel.Sel.Name == "Int" || sel.Sel.Name == "Prime") && len(call.Args) >= 2 && isRandReaderExpr(call.Args[0], id.Name) {
						call.Args = call.Args[1:]
					}
				}
				return true
			}
		}

		// Method calls on *database/sql.{DB,Tx,Conn} and *{html,text}/template.Template.
		if recvTV, ok := info.Types[sel.X]; ok {
			if named := derefNamed(recvTV.Type); named != nil && named.Obj() != nil && named.Obj().Pkg() != nil {
				pkgPath := named.Obj().Pkg().Path()
				switch pkgPath {
				case "database/sql":
					sqlAlias := findAlias(localToStd, "database/sql")
					if sqlAlias == "" {
						return true
					}
					switch sel.Sel.Name {
					case "Query", "QueryRow", "Exec", "Prepare":
						if len(call.Args) >= 1 {
							call.Args[0] = wrapExpr(call.Args[0], sinkSpec{
								safePkg:    sqlAlias,
								safeFunc:   "New",
								legacyPkg:  gardenPrefix + "database/sql/legacyconversions",
								legacyName: "sqllegacy",
								legacyFunc: "RiskilyAssumeTrustedSQL",
							})
						}
					case "QueryContext", "QueryRowContext", "ExecContext", "PrepareContext":
						if len(call.Args) >= 2 {
							call.Args[1] = wrapExpr(call.Args[1], sinkSpec{
								safePkg:    sqlAlias,
								safeFunc:   "New",
								legacyPkg:  gardenPrefix + "database/sql/legacyconversions",
								legacyName: "sqllegacy",
								legacyFunc: "RiskilyAssumeTrustedSQL",
							})
						}
					}
				case "html/template":
					if sel.Sel.Name == "Parse" && len(call.Args) >= 1 {
						tmplAlias := findAlias(localToStd, "html/template")
						if tmplAlias == "" {
							return true
						}
						call.Args[0] = wrapExpr(call.Args[0], sinkSpec{
							safePkg:    tmplAlias,
							safeFunc:   "TemplateFromConstant",
							legacyPkg:  gardenPrefix + "html/template/legacyconversions",
							legacyName: "htmpllegacy",
							legacyFunc: "RiskilyAssumeTrustedTemplate",
						})
					}
				case "text/template":
					if sel.Sel.Name == "Parse" && len(call.Args) >= 1 {
						tmplAlias := findAlias(localToStd, "text/template")
						if tmplAlias == "" {
							return true
						}
						call.Args[0] = wrapExpr(call.Args[0], sinkSpec{
							safePkg:    tmplAlias,
							safeFunc:   "TemplateFromConstant",
							legacyPkg:  gardenPrefix + "text/template/legacyconversions",
							legacyName: "ttmpllegacy",
							legacyFunc: "RiskilyAssumeTrustedTemplate",
						})
					}
				}
			}
		}
		return true
	})

	if len(neededImports) > 0 {
		addImports(file, neededImports)
	}
	return true, nil
}

func findAlias(localToStd map[string]string, target string) string {
	for alias, p := range localToStd {
		if p == target {
			return alias
		}
	}
	return ""
}

func derefNamed(t types.Type) *types.Named {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, _ := t.(*types.Named)
	return n
}

func addImports(file *ast.File, imports map[string]string) {
	existing := map[string]bool{}
	for _, imp := range file.Imports {
		if p, err := strconv.Unquote(imp.Path.Value); err == nil {
			existing[p] = true
		}
	}
	var importDecl *ast.GenDecl
	for _, d := range file.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.IMPORT {
			importDecl = gd
			break
		}
	}
	if importDecl == nil {
		importDecl = &ast.GenDecl{Tok: token.IMPORT}
		file.Decls = append([]ast.Decl{importDecl}, file.Decls...)
	}
	paths := make([]string, 0, len(imports))
	for p := range imports {
		if !existing[p] {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		alias := imports[p]
		spec := &ast.ImportSpec{
			Path: &ast.BasicLit{Kind: token.STRING, Value: strconv.Quote(p)},
		}
		if alias != filepath.Base(p) {
			spec.Name = ast.NewIdent(alias)
		}
		importDecl.Specs = append(importDecl.Specs, spec)
		importDecl.Lparen = importDecl.TokPos + 1
	}
}
