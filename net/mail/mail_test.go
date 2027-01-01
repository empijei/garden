package mail_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/empijei/garden/net/mail"
)

func TestMailRejectsHeaderInjectionAndOversizedMessages(t *testing.T) {
	a, err := mail.ParseAddress("Alice <alice@example.com>")
	if err != nil || a.Address != "alice@example.com" {
		t.Fatalf("ParseAddress valid = %v, %v", a, err)
	}
	for _, bad := range []string{
		"alice@example.com\r\nBcc: evil@example.com",
		"alice@example.com\nX-Injected: 1",
		"alice\x00@example.com",
	} {
		if _, err := mail.ParseAddress(bad); err == nil {
			t.Errorf("ParseAddress(%q) unexpectedly succeeded", bad)
		}
		if _, err := mail.ParseAddressList(bad); err == nil {
			t.Errorf("ParseAddressList(%q) unexpectedly succeeded", bad)
		}
	}

	raw := "From: alice@example.com\r\nSubject: Hi\r\n\r\n" + strings.Repeat("x", 200)
	if _, err := mail.ReadMessageWithLimit(strings.NewReader(raw), 64); !errors.Is(err, mail.ErrMessageTooLarge) {
		t.Fatalf("expected ErrMessageTooLarge, got %v", err)
	}
	msg, err := mail.ReadMessageWithLimit(strings.NewReader(raw), 1024)
	if err != nil || msg.Header.Get("Subject") != "Hi" {
		t.Fatalf("ReadMessageWithLimit valid = %v, %v", msg, err)
	}
}

func FuzzParseAddress(f *testing.F) {
	f.Add("Alice <alice@example.com>")
	f.Add("a@b.com\r\nBcc: x@y.com")
	f.Fuzz(func(t *testing.T, s string) {
		a, err := mail.ParseAddress(s)
		if err == nil && (strings.ContainsAny(a.Address, "\r\n\x00") || strings.ContainsAny(a.Name, "\r\n\x00")) {
			t.Fatalf("ParseAddress leaked CR/LF/NUL: %+v", a)
		}
	})
}
