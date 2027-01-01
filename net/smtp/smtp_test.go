package smtp_test

import (
	"context"
	"errors"
	"testing"

	"github.com/empijei/garden/net"
	"github.com/empijei/garden/net/smtp"
)

func TestSMTPBlocksSSRFAndCRLFInjection(t *testing.T) {
	ctx := context.Background()
	if err := smtp.SendMail(ctx, "127.0.0.1:25", nil, nil, "a@example.com\r\nRCPT TO:evil@example.com", []string{"b@example.com"}, []byte("hi")); err == nil {
		t.Fatal("expected CRLF in sender to be rejected")
	}
	if err := smtp.SendMail(ctx, "127.0.0.1:25", nil, nil, "a@example.com", []string{"b@example.com\nDATA"}, []byte("hi")); err == nil {
		t.Fatal("expected LF in recipient to be rejected")
	}
	if _, err := smtp.DialStartTLS(ctx, "169.254.169.254:25", nil); !errors.Is(err, net.ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress on metadata IP, got %v", err)
	}
	if _, err := smtp.DialTLS(ctx, "127.0.0.1:465", nil); !errors.Is(err, net.ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress on loopback SMTPS, got %v", err)
	}
}
