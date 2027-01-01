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
