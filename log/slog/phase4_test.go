package slog_test

import (
	"bytes"
	stdjson "encoding/json"
	stdfmt "fmt"
	"strings"
	"testing"

	"github.com/empijei/garden/fmt"
	"github.com/empijei/garden/internal/compiletest"
	"github.com/empijei/garden/log/slog"
	"github.com/empijei/garden/regexp"
	"github.com/empijei/garden/regexp/legacyconversions"
	"github.com/empijei/garden/regexp/uncheckedconversions"
)

func TestRegexpAndFmt(t *testing.T) {
	re := regexp.MustCompile(regexp.FromConstant(`^[a-z]+$`))
	if !re.MatchString("garden") || re.MatchString("123") {
		t.Fatal("unexpected regexp match result")
	}
	lit := regexp.MustCompile(regexp.FromLiteral("a.b+c"))
	if !lit.MatchString("a.b+c") || lit.MatchString("axb+c") {
		t.Fatal("FromLiteral did not escape metacharacters")
	}
	if _, err := uncheckedconversions.TrustedRegexFromStringKnownToSatisfyTypeContract(strings.Repeat("a", 5000)); err == nil {
		t.Fatal("expected oversized unchecked regex to fail")
	}
	_ = legacyconversions.RiskilyAssumeTrustedRegex(".*")

	if got := fmt.Sprintf("hi %s", "gopher"); got != "hi gopher" {
		t.Fatalf("Sprintf = %q", got)
	}
}

func TestSlogSanitizationAndSecretRedaction(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	sec := slog.NewSecret("super-secret-api-key")

	logger.Info("msg\r\nlevel=ERROR fake=1",
		slog.String("user", "alice\x1b[31m"),
		slog.Any("token", sec),
	)
	out := buf.String()
	if strings.Contains(out, "\nlevel=ERROR") || strings.Contains(out, "\r") || strings.Contains(out, "\x1b") {
		t.Fatalf("log injection was not sanitized: %q", out)
	}
	if strings.Contains(out, "super-secret-api-key") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("secret was not redacted in slog: %q", out)
	}

	if got := stdfmt.Sprintf("%v %#v", sec, sec); got != "[REDACTED] [REDACTED]" {
		t.Fatalf("fmt leaked secret: %q", got)
	}
	jb, err := stdjson.Marshal(sec)
	if err != nil || string(jb) != `"[REDACTED]"` {
		t.Fatalf("json leaked secret: %q, %v", jb, err)
	}
	if sec.Expose() != "super-secret-api-key" {
		t.Fatal("Expose() did not return underlying value")
	}
}

func TestPhase4CompileTimeSafety(t *testing.T) {
	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "runtime_string_regexp_Compile",
			Src: `package p
import "github.com/empijei/garden/regexp"
func bad(s string) { _, _ = regexp.Compile(s) }
`,
		},
		{
			Name: "runtime_string_fmt_Sprintf",
			Src: `package p
import "github.com/empijei/garden/fmt"
func bad(s string) string { return fmt.Sprintf(s) }
`,
		},
	})
}
