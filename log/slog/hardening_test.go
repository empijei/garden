package slog_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/empijei/garden/log/slog"
)

func TestSanitizeKindAnyUnicodeAndSecretMarshalText(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))

	// Error value with ANSI escape, newline, C1 CSI (U+009B), and bidi override (U+202E).
	errVal := errors.New("boom\n\x1b[31m\u009bred\u202espoof")
	logger.Error("failed", slog.Any("err", errVal))
	out := buf.String()
	if strings.ContainsRune(out, '\x1b') || strings.ContainsRune(out, '\u009b') || strings.ContainsRune(out, '\u202e') {
		t.Fatalf("unsanitized control/bidi runes leaked in TextHandler output: %q", out)
	}
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("expected single log line, got %q", out)
	}

	sec := slog.NewSecret("super-secret-token")
	txt, err := sec.MarshalText()
	if err != nil || string(txt) != "[REDACTED]" {
		t.Fatalf("Secret.MarshalText = %q, %v", txt, err)
	}
}

func FuzzSanitizeString(f *testing.F) {
	f.Add("hello\nworld\x1b[31m\u202e")
	f.Fuzz(func(t *testing.T, s string) {
		out := slog.SanitizeString(s)
		for _, r := range out {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 {
				t.Fatalf("SanitizeString leaked control rune %U in %q", r, out)
			}
		}
	})
}
