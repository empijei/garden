package gardenlint_test

import (
	"path/filepath"
	"testing"

	"github.com/empijei/garden/cmd/gardenlint"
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
