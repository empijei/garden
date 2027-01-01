package compiletest_test

import (
	"testing"

	"github.com/empijei/garden/internal/compiletest"
)

func TestMustCompileAndFail(t *testing.T) {
	compiletest.MustCompile(t, `package pos
func OK() int { return 42 }
`)

	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "type_mismatch",
			Src: `package neg
type sc string
func needConst(sc) {}
func bad(s string) { needConst(s) }
`,
			WantErrSubstr: "cannot use s (variable of type string) as sc value",
		},
		{
			Name: "internal_raw_blocked",
			Src: `package neg
import "github.com/empijei/garden/internal/raw"
func bad() { _ = raw.TrustedSQL }
`,
			WantErrSubstr: "use of internal package github.com/empijei/garden/internal/raw not allowed",
		},
	})
}
