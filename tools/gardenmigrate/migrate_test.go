package gardenmigrate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/empijei/garden/tools/gardenmigrate"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestRewriteAndBurndownEndToEnd(t *testing.T) {
	dir := t.TempDir()
	gomod := "module example.com/legacy\n\ngo 1.25.0\n\nrequire github.com/empijei/garden v0.0.0\n\nreplace github.com/empijei/garden => " + repoRoot(t) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0o600); err != nil {
		t.Fatal(err)
	}

	legacySrc := `package legacy

import (
	"context"
	"database/sql"
	"flag"
	ht "html/template"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	tt "text/template"
)

func RunQueries(db *sql.DB, dynSQL string) {
	_, _ = db.Query("SELECT 1")
	_, _ = db.QueryContext(context.Background(), dynSQL)
}

func RunCmds(dynCmd string) {
	_ = exec.Command("/bin/echo", "hi")
	_ = exec.Command(dynCmd)
}

func CompileRegex(dynRe string) {
	_, _ = regexp.Compile("^[a-z]+$")
	_, _ = regexp.Compile(dynRe)
}

func ReadFiles(dynPath, dynVal string) {
	_, _ = os.ReadFile("/tmp/const.txt")
	_, _ = os.ReadFile(dynPath)
	_ = os.Setenv("MY_CONST", "ok")
	_ = os.Setenv("MY_DYN", dynVal)
	_ = flag.NewFlagSet("x", flag.ContinueOnError)
	_ = slog.String("k", "v")
}

func ParseTemplates(dynTmpl string) {
	_, _ = ht.New("h").Parse("<p>{{.}}</p>")
	_, _ = ht.New("hd").Parse(dynTmpl)
	_, _ = tt.New("t").Parse("hi {{.}}")
	_, _ = tt.New("td").Parse(dynTmpl)
}
`
	srcPath := filepath.Join(dir, "legacy.go")
	if err := os.WriteFile(srcPath, []byte(legacySrc), 0o600); err != nil {
		t.Fatal(err)
	}

	modified, err := gardenmigrate.Rewrite(dir, true)
	if err != nil {
		t.Fatalf("Rewrite failed: %v", err)
	}
	if len(modified) != 1 {
		t.Fatalf("expected 1 modified file, got %v", modified)
	}

	afterBytes, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	for _, want := range []string{
		`sql.New("SELECT 1")`,
		`sqllegacy.RiskilyAssumeTrustedSQL(dynSQL)`,
		`exec.CommandContext(context.TODO(), exec.NewCommand("/bin/echo"), "hi")`,
		`execlegacy.RiskilyAssumeTrustedCommand(dynCmd)`,
		`regexp.FromConstant("^[a-z]+$")`,
		`regexplegacy.RiskilyAssumeTrustedRegex(dynRe)`,
		`os.PathFromConstant("/tmp/const.txt")`,
		`oslegacy.RiskilyAssumeTrustedPath(dynPath)`,
		`os.EnvValueFromConstant("ok")`,
		`oslegacy.RiskilyAssumeTrustedEnvValue(dynVal)`,
		`ht.TemplateFromConstant("<p>{{.}}</p>")`,
		`htmpllegacy.RiskilyAssumeTrustedTemplate(dynTmpl)`,
		`tt.TemplateFromConstant("hi {{.}}")`,
		`ttmpllegacy.RiskilyAssumeTrustedTemplate(dynTmpl)`,
		`"github.com/empijei/garden/flag"`,
		`"github.com/empijei/garden/log/slog"`,
	} {
		if !strings.Contains(after, want) {
			t.Errorf("migrated code missing %q\nGot:\n%s", want, after)
		}
	}

	// Verify migrated module compiles cleanly.
	build := exec.Command("go", "build", "./...")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOCACHE=/tmp/garden-gocache")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("migrated module failed to build (%v):\n%s\nCode:\n%s", err, out, after)
	}

	// Verify burndown reports exactly 7 legacyconversions entries.
	rep, err := gardenmigrate.Burndown(dir)
	if err != nil {
		t.Fatalf("Burndown failed: %v", err)
	}
	if rep.LegacyCount != 7 || rep.UncheckedCount != 0 {
		t.Fatalf("burndown counts = legacy:%d unchecked:%d, want 7/0\n%s", rep.LegacyCount, rep.UncheckedCount, rep.FormatText())
	}
}

func TestRewriteCompatGuardsAndTransforms(t *testing.T) {
	dir := t.TempDir()
	gomod := "module example.com/compat\n\ngo 1.25.0\n\nrequire github.com/empijei/garden v0.0.0\n\nreplace github.com/empijei/garden => " + repoRoot(t) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0o600); err != nil {
		t.Fatal(err)
	}

	compatSrc := `package compat

import (
	"crypto/rand"
	"encoding/json"
	"encoding/xml"
	"math/big"
	"os"
	"strings"
)

func UseCompatible(dynDir string) {
	var v struct{ A int }
	_ = json.NewDecoder(strings.NewReader("{\"A\":1}")).Decode(&v)
	var x struct{ B string }
	_ = xml.NewDecoder(strings.NewReader("<x><B>ok</B></x>")).Decode(&x)
	_, _ = rand.Int(rand.Reader, big.NewInt(10))
	_, _ = rand.Prime(rand.Reader, 128)
	_, _ = os.CreateTemp("", "p-*")
	_, _ = os.MkdirTemp(dynDir, "p-*")
}
`
	skipSrc := `package compat

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func UseIncompatible(dynFmt, dynKey string) {
	r := csv.NewReader(strings.NewReader("a;b\n"))
	r.Comma = ';'
	_, _ = r.Read()
	_ = fmt.Sprintf(dynFmt, 1)
	_ = filepath.Join("a", "b")
	_ = os.Setenv(dynKey, "v")
}
`
	compatPath := filepath.Join(dir, "compat.go")
	skipPath := filepath.Join(dir, "skip.go")
	if err := os.WriteFile(compatPath, []byte(compatSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(skipPath, []byte(skipSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := gardenmigrate.Rewrite(dir, true); err != nil {
		t.Fatalf("Rewrite failed: %v", err)
	}

	compatAfterBytes, err := os.ReadFile(compatPath)
	if err != nil {
		t.Fatal(err)
	}
	compatAfter := string(compatAfterBytes)
	for _, want := range []string{
		`"github.com/empijei/garden/crypto/rand"`,
		`"github.com/empijei/garden/encoding/json"`,
		`"github.com/empijei/garden/encoding/xml"`,
		`"github.com/empijei/garden/os"`,
		`rand.Int(big.NewInt(10))`,
		`rand.Prime(128)`,
		`os.CreateTemp(os.PathFromConstant(""), "p-*")`,
		`os.MkdirTemp(oslegacy.RiskilyAssumeTrustedPath(dynDir), "p-*")`,
	} {
		if !strings.Contains(compatAfter, want) {
			t.Errorf("compat.go missing %q\nGot:\n%s", want, compatAfter)
		}
	}

	skipAfterBytes, err := os.ReadFile(skipPath)
	if err != nil {
		t.Fatal(err)
	}
	skipAfter := string(skipAfterBytes)
	for _, untouched := range []string{
		`"encoding/csv"`,
		`"fmt"`,
		`"os"`,
		`"path/filepath"`,
	} {
		if !strings.Contains(skipAfter, untouched) {
			t.Errorf("skip.go unexpectedly rewrote %s\nGot:\n%s", untouched, skipAfter)
		}
	}
	if strings.Contains(skipAfter, "github.com/empijei/garden/") {
		t.Errorf("skip.go should not have rewritten incompatible imports\nGot:\n%s", skipAfter)
	}

	build := exec.Command("go", "build", "./...")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOCACHE=/tmp/garden-gocache")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("migrated compat module failed to build (%v):\n%s\ncompat.go:\n%s\nskip.go:\n%s", err, out, compatAfter, skipAfter)
	}
}

func TestSupportedPkgsUpToDate(t *testing.T) {
	root := repoRoot(t)
	cmd := exec.Command("go", "run", "./cmd/updatelist", "-root", root)
	cmd.Dir = filepath.Join(root, "tools", "gardenmigrate")
	cmd.Env = append(os.Environ(), "GOCACHE=/tmp/garden-gocache")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("updatelist failed (%v):\n%s", err, out)
	}
	want, err := os.ReadFile(filepath.Join(root, "tools", "gardenmigrate", "supportedpkg.go"))
	if err != nil {
		t.Fatalf("read supportedpkg.go: %v", err)
	}
	if string(out) != string(want) {
		t.Fatalf("supportedpkg.go is out of date; run `cd tools && go generate ./gardenmigrate`\n--- got ---\n%s\n--- want ---\n%s", out, want)
	}
	content := string(want)
	for _, excluded := range []string{`"archive"`, `"compress"`, `"crypto"`, `"database"`, `"encoding"`, `"log"`, `"mime"`, `"path"`, `"text"`} {
		if strings.Contains(content, "\t"+excluded+",") {
			t.Errorf("supportedpkg.go should not include non-importable directory %s", excluded)
		}
	}
}

func TestRewriteHTTPTLSTemplateAndWarnings(t *testing.T) {
	dir := t.TempDir()
	gomod := "module example.com/webapp\n\ngo 1.25.0\n\nrequire github.com/empijei/garden v0.0.0\n\nreplace github.com/empijei/garden => " + repoRoot(t) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0o600); err != nil {
		t.Fatal(err)
	}

	src := `package webapp

import (
	"context"
	"crypto/tls"
	"html/template"
	"net/http"
)

func Handlers(dynURL, dynCert, dynKey, dynHTML, dynJS, dynCSS string, mux http.Handler) {
	_ = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/home", http.StatusFound)
		http.Redirect(w, r, dynURL, http.StatusFound)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "123"})
	}
	_, _ = http.NewRequest(http.MethodGet, "https://example.com", nil)
	_, _ = http.NewRequest(http.MethodGet, dynURL, nil)
	_, _ = http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.com/a", nil)
	_, _ = http.NewRequestWithContext(context.Background(), http.MethodGet, dynURL, nil)

	_ = http.ListenAndServe(":8080", mux)
	_ = http.ListenAndServeTLS(":8443", "cert.pem", "key.pem", mux)
	_ = http.ListenAndServeTLS(":8443", dynCert, dynKey, mux)

	var srv *http.Server
	_ = srv.ListenAndServeTLS("cert.pem", "key.pem")
	_ = srv.ListenAndServeTLS(dynCert, dynKey)

	_, _ = tls.LoadX509KeyPair("cert.pem", "key.pem")
	_, _ = tls.LoadX509KeyPair(dynCert, dynKey)

	var _ template.HTML = template.HTML("<b>hi</b>")
	var _ template.HTML = template.HTML(dynHTML)
	var _ template.JS = template.JS("1+1")
	var _ template.JS = template.JS(dynJS)
	var _ template.CSS = template.CSS("color:red")
	var _ template.CSS = template.CSS(dynCSS)
	var _ template.URL = template.URL("https://example.com")
	var _ template.URL = template.URL(dynURL)
}
`
	srcPath := filepath.Join(dir, "webapp.go")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	// Dry-run with RewriteWithOptions returns unified diff and warnings without modifying file.
	dryChanges, err := gardenmigrate.RewriteWithOptions(dir, gardenmigrate.RewriteOptions{Write: false})
	if err != nil {
		t.Fatalf("dry-run RewriteWithOptions failed: %v", err)
	}
	if len(dryChanges) != 1 {
		t.Fatalf("expected 1 change, got %d", len(dryChanges))
	}
	if !strings.Contains(dryChanges[0].Diff, "--- ") || !strings.Contains(dryChanges[0].Diff, "+++ ") || !strings.Contains(dryChanges[0].Diff, "+") {
		t.Fatalf("expected unified diff output, got:\n%s", dryChanges[0].Diff)
	}
	if len(dryChanges[0].Warnings) != 1 || !strings.Contains(dryChanges[0].Warnings[0], "SetCookie") {
		t.Fatalf("expected SetCookie warning, got %v", dryChanges[0].Warnings)
	}
	unchangedBytes, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(unchangedBytes) != src {
		t.Fatalf("dry-run modified file on disk")
	}

	// Apply rewrite.
	if _, err := gardenmigrate.RewriteWithOptions(dir, gardenmigrate.RewriteOptions{Write: true}); err != nil {
		t.Fatalf("write RewriteWithOptions failed: %v", err)
	}
	afterBytes, err := os.ReadFile(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	for _, want := range []string{
		`http.Redirect(w, r, url.FromConstant("/home"), http.StatusFound)`,
		`http.Redirect(w, r, legacyurl.RiskilyAssumeTrustedURL(dynURL), http.StatusFound)`,
		`http.NewRequestWithContext(context.TODO(), http.MethodGet, url.FromConstant("https://example.com"), nil)`,
		`http.NewRequestWithContext(context.TODO(), http.MethodGet, legacyurl.RiskilyAssumeTrustedURL(dynURL), nil)`,
		`http.NewRequestWithContext(context.Background(), http.MethodGet, url.FromConstant("https://example.com/a"), nil)`,
		`http.NewRequestWithContext(context.Background(), http.MethodGet, legacyurl.RiskilyAssumeTrustedURL(dynURL), nil)`,
		`http.NewReportOnlyServer(":8080", mux).ListenAndServe()`,
		`http.NewReportOnlyServer(":8443", mux).ListenAndServeTLS(os.PathFromConstant("cert.pem"), os.PathFromConstant("key.pem"))`,
		`http.NewReportOnlyServer(":8443", mux).ListenAndServeTLS(oslegacy.RiskilyAssumeTrustedPath(dynCert), oslegacy.RiskilyAssumeTrustedPath(dynKey))`,
		`srv.ListenAndServeTLS(os.PathFromConstant("cert.pem"), os.PathFromConstant("key.pem"))`,
		`srv.ListenAndServeTLS(oslegacy.RiskilyAssumeTrustedPath(dynCert), oslegacy.RiskilyAssumeTrustedPath(dynKey))`,
		`tls.LoadX509KeyPair(os.PathFromConstant("cert.pem"), os.PathFromConstant("key.pem"))`,
		`tls.LoadX509KeyPair(oslegacy.RiskilyAssumeTrustedPath(dynCert), oslegacy.RiskilyAssumeTrustedPath(dynKey))`,
		`var _ template.TrustedHTML = template.HTMLFromConstant("<b>hi</b>")`,
		`var _ template.TrustedHTML = htmpllegacy.RiskilyAssumeTrustedHTML(dynHTML)`,
		`var _ template.TrustedScript = template.ScriptFromConstant("1+1")`,
		`var _ template.TrustedScript = htmpllegacy.RiskilyAssumeTrustedScript(dynJS)`,
		`var _ template.TrustedStyle = template.StyleFromConstant("color:red")`,
		`var _ template.TrustedStyle = htmpllegacy.RiskilyAssumeTrustedStyle(dynCSS)`,
		`var _ template.TrustedURL = url.FromConstant("https://example.com")`,
		`var _ template.TrustedURL = legacyurl.RiskilyAssumeTrustedURL(dynURL)`,
		`legacyurl "github.com/empijei/garden/net/url/legacyconversions"`,
		`oslegacy "github.com/empijei/garden/os/legacyconversions"`,
		`htmpllegacy "github.com/empijei/garden/html/template/legacyconversions"`,
	} {
		if !strings.Contains(after, want) {
			t.Errorf("webapp.go missing %q\nGot:\n%s", want, after)
		}
	}

	build := exec.Command("go", "build", "./...")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOCACHE=/tmp/garden-gocache")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("migrated webapp module failed to build (%v):\n%s\nCode:\n%s", err, out, after)
	}
}

func TestGardenmigrateCLIVerboseAndWarning(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "gardenmigrate")
	build := exec.Command("go", "build", "-o", bin, "./cmd/gardenmigrate")
	build.Env = append(os.Environ(), "GOCACHE=/tmp/garden-gocache")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/gardenmigrate failed: %v\n%s", err, out)
	}

	dir := t.TempDir()
	gomod := "module example.com/cli\n\ngo 1.25.0\n\nrequire github.com/empijei/garden v0.0.0\n\nreplace github.com/empijei/garden => " + repoRoot(t) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0o600); err != nil {
		t.Fatal(err)
	}
	src := `package cli

import "net/http"

func H(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/next", http.StatusFound)
	http.SetCookie(w, &http.Cookie{Name: "a", Value: "b"})
}
`
	if err := os.WriteFile(filepath.Join(dir, "cli.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, flag := range []string{"-v", "-verbose"} {
		cmd := exec.Command(bin, "rewrite", flag, dir)
		cmd.Env = append(os.Environ(), "GOCACHE=/tmp/garden-gocache")
		var stdout, stderr strings.Builder
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("gardenmigrate rewrite %s failed: %v\nstdout: %s\nstderr: %s", flag, err, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), `url.FromConstant("/next")`) {
			t.Errorf("flag %s stdout missing diff line:\n%s", flag, stdout.String())
		}
		if !strings.Contains(stderr.String(), "SetCookie") {
			t.Errorf("flag %s stderr missing SetCookie warning:\n%s", flag, stderr.String())
		}
	}
}

func TestRewritePreservesGoEmbedComment(t *testing.T) {
	dir := t.TempDir()
	gomod := "module example.com/embedcase\n\ngo 1.25.0\n\nrequire github.com/empijei/garden v0.0.0\n\nreplace github.com/empijei/garden => " + repoRoot(t) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "templates"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "templates", "index.html"), []byte("<h1>hi</h1>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "notes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes", "notes.go"), []byte("package notes\n\nconst Name = \"n\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	groupedSrc := `package embedcase

import (
	"embed"
	"html/template"
	"net/http"

	"example.com/embedcase/notes"
)

//go:embed templates/*.html
var templateFS embed.FS

func GroupedHandler(w http.ResponseWriter, r *http.Request, dynURL, dynHTML string) {
	_ = notes.Name
	_ = template.HTML("<b>hi</b>")
	_ = template.HTML(dynHTML)
	http.Redirect(w, r, "/home", http.StatusFound)
	http.Redirect(w, r, dynURL, http.StatusFound)
	_ = templateFS
}
`
	singleSrc := `package embedcase

import "embed"
import "net/http"

//go:embed templates/*.html
var singleFS embed.FS

func SingleHandler(w http.ResponseWriter, r *http.Request, dynURL string) {
	http.Redirect(w, r, "/single", http.StatusFound)
	http.Redirect(w, r, dynURL, http.StatusFound)
	_ = singleFS
}
`
	groupedPath := filepath.Join(dir, "grouped.go")
	singlePath := filepath.Join(dir, "single.go")
	if err := os.WriteFile(groupedPath, []byte(groupedSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singlePath, []byte(singleSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := gardenmigrate.Rewrite(dir, true); err != nil {
		t.Fatalf("Rewrite failed: %v", err)
	}

	for _, tc := range []struct {
		path string
		want []string
	}{
		{
			groupedPath,
			[]string{
				`htmpllegacy "github.com/empijei/garden/html/template/legacyconversions"`,
				`"github.com/empijei/garden/net/url"`,
				`legacyurl "github.com/empijei/garden/net/url/legacyconversions"`,
				")\n\n//go:embed templates/*.html\nvar templateFS embed.FS",
			},
		},
		{
			singlePath,
			[]string{
				`"github.com/empijei/garden/net/url"`,
				`legacyurl "github.com/empijei/garden/net/url/legacyconversions"`,
				")\n\n//go:embed templates/*.html\nvar singleFS embed.FS",
			},
		},
	} {
		afterBytes, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		after := string(afterBytes)
		for _, want := range tc.want {
			if !strings.Contains(after, want) {
				t.Errorf("%s missing %q\nGot:\n%s", filepath.Base(tc.path), want, after)
			}
		}
	}

	build := exec.Command("go", "build", "./...")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOCACHE=/tmp/garden-gocache")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("migrated embedcase module failed to build (%v):\n%s", err, out)
	}
}
