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
