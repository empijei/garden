package flag_test

import (
	"io"
	"strings"
	"testing"

	"github.com/empijei/garden/flag"
	"github.com/empijei/garden/internal/compiletest"
)

func TestSafeStringAndEnumFlags(t *testing.T) {
	fs := flag.NewFlagSet("app", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	name := flag.SafeStringOn(fs, "name", "world", "user name")
	mode := flag.SafeEnumOn(fs, "mode", "prod", []string{"dev", "staging", "prod"}, "run mode")

	if err := fs.Parse([]string{"-name", "gopher", "-mode", "staging"}); err != nil {
		t.Fatalf("Parse valid flags: %v", err)
	}
	if name.String() != "gopher" || name.Get().(string) != "gopher" {
		t.Fatalf("name = %q", name.String())
	}
	if mode.String() != "staging" {
		t.Fatalf("mode = %q", mode.String())
	}

	// Reject disallowed enum value.
	if err := fs.Parse([]string{"-mode", "unsafe"}); err == nil {
		t.Fatal("expected invalid enum value to fail")
	}

	// Reject adversarial inputs.
	for _, bad := range []string{
		"a\x00b",
		"line1\nline2",
		"line1\rline2",
		"\x1b[31mred\x1b[0m",
		string([]byte{0xff, 0xfe}),
		strings.Repeat("a", flag.DefaultMaxSafeStringLen+1),
	} {
		if err := fs.Parse([]string{"-name", bad}); err == nil {
			t.Errorf("expected bad flag value %q to be rejected", bad)
		}
	}

	// Custom MaxLen works.
	short := flag.SafeStringOn(fs, "short", "ok", "short value")
	if err := short.SetMaxLen(4); err != nil {
		t.Fatalf("SetMaxLen: %v", err)
	}
	if err := short.Set("12345"); err == nil {
		t.Fatal("expected value exceeding custom maxLen to fail")
	}
}

func TestSafeStringCompileTimeSafety(t *testing.T) {
	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "raw_string_SafeString_name",
			Src: `package p
import "github.com/empijei/garden/flag"
func bad(n string) { _ = flag.SafeString(n, "def", "usage") }
`,
		},
		{
			Name: "raw_string_SafeString_default",
			Src: `package p
import "github.com/empijei/garden/flag"
func bad(d string) { _ = flag.SafeString("name", d, "usage") }
`,
		},
		{
			Name: "raw_string_SafeStringFromConstant",
			Src: `package p
import "github.com/empijei/garden/flag"
func bad(s string) { _ = flag.SafeStringFromConstant(s) }
`,
		},
		{
			Name: "struct_literal_forgery",
			Src: `package p
import "github.com/empijei/garden/flag"
func bad() flag.SafeStringValue { return flag.SafeStringValue{s: "\x00"} }
`,
		},
	})
}
