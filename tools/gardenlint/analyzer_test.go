package gardenlint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/empijei/garden/tools/gardenlint"
	"golang.org/x/tools/go/analysis/analysistest"
)

func TestAnalyzer(t *testing.T) {
	testdata := filepath.Join(analysistest.TestData(), "mod")
	analysistest.Run(t, testdata, gardenlint.NewConfiguredAnalyzer(false, map[string]bool{}),
		"example.com/testmod/imports",
		"example.com/testmod/generics",
		"example.com/testmod/httpwriter",
	)
}

func TestAllowStdlibAndBaseline(t *testing.T) {
	testdata := filepath.Join(analysistest.TestData(), "mod")
	analysistest.Run(t, testdata, gardenlint.NewConfiguredAnalyzerWithOptions(gardenlint.Options{
		AllowStdlib: gardenlint.ParseAllowStdlib("math/rand/v2,example.com/testmod/allowstdlib=reflect"),
	}), "example.com/testmod/allowstdlib")

	analysistest.Run(t, testdata, gardenlint.NewConfiguredAnalyzerWithOptions(gardenlint.Options{
		Baseline: &gardenlint.Baseline{
			Entries: []gardenlint.BaselineEntry{
				{
					File:     "baseline/baseline.go",
					Kind:     "legacy",
					Package:  "github.com/empijei/garden/database/sql/legacyconversions",
					Function: "RiskilyAssumeTrustedSQL",
				},
			},
		},
	}), "example.com/testmod/baseline")
	analysistest.Run(t, testdata, gardenlint.NewConfiguredAnalyzerWithOptions(gardenlint.Options{
		AllowStdlib: gardenlint.ParseAllowStdlib("example.com/testmod/servecontent=net/http"),
	}), "example.com/testmod/servecontent")
}

func TestSkipTestsByDefaultAndCheckTestsFlag(t *testing.T) {
	testdata := filepath.Join(analysistest.TestData(), "mod")
	// Default CheckTests=false skips *_test.go files completely.
	analysistest.Run(t, testdata, gardenlint.NewConfiguredAnalyzerWithOptions(gardenlint.Options{
		CheckTests: false,
	}), "example.com/testmod/testskipdefault")
	// Opt-in CheckTests=true enforces all rules inside *_test.go files.
	analysistest.Run(t, testdata, gardenlint.NewConfiguredAnalyzerWithOptions(gardenlint.Options{
		CheckTests: true,
	}), "example.com/testmod/testskip")
}

func TestGardenlintCLISmoke(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "gardenlint")
	build := exec.Command("go", "build", "-o", bin, "./cmd/gardenlint")
	build.Env = append(os.Environ(), "GOCACHE=/tmp/garden-gocache")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ./cmd/gardenlint failed: %v\n%s", err, out)
	}
	help := exec.Command(bin, "-help")
	outBytes, err := help.CombinedOutput()
	out := string(outBytes)
	// flag.Parse exits 0 or 2 on -help; panics exit 2 with "panic:".
	if strings.Contains(out, "panic:") || strings.Contains(out, "flag redefined") {
		t.Fatalf("gardenlint -help panicked (%v):\n%s", err, out)
	}
	for _, want := range []string{"-git-diff", "-check-tests"} {
		if !strings.Contains(out, want) {
			t.Errorf("gardenlint -help missing %q:\n%s", want, out)
		}
	}
}

func TestParseUnifiedDiffAddedLines(t *testing.T) {
	diff := []byte("diff --git a/pkg/foo.go b/pkg/foo.go\n" +
		"--- a/pkg/foo.go\n" +
		"+++ b/pkg/foo.go\n" +
		"@@ -10,0 +11,2 @@ func f() {\n" +
		"+\t_ = legacy.RiskilyAssumeTrustedSQL(q)\n" +
		"+\t_ = other()\n")
	added := gardenlint.ParseUnifiedDiffAddedLines(diff)
	if !added["pkg/foo.go"][11] || !added["pkg/foo.go"][12] || added["pkg/foo.go"][10] {
		t.Fatalf("unexpected diff lines: %+v", added)
	}
}
