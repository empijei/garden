package crypto_test

import (
	"context"
	"crypto/sha1"
	"errors"
	"testing"

	"github.com/empijei/garden/crypto/rsa"
	"github.com/empijei/garden/crypto/tls"
	"github.com/empijei/garden/net"
)

func TestTLSDialContextBlocksSSRF(t *testing.T) {
	_, err := tls.DialContext(context.Background(), "tcp", "169.254.169.254:443", tls.NewConfig())
	if !errors.Is(err, net.ErrBlockedAddress) {
		t.Fatalf("tls.DialContext to metadata IP = %v, want ErrBlockedAddress", err)
	}
}

func TestRSAOAEPRejectsWeakHashAndNil(t *testing.T) {
	priv, err := rsa.GenerateKey(2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if _, err := rsa.EncryptOAEP(nil, &priv.PublicKey, []byte("hi"), nil); err == nil {
		t.Fatal("expected nil hash to fail in EncryptOAEP")
	}
	if _, err := rsa.EncryptOAEP(sha1.New(), &priv.PublicKey, []byte("hi"), nil); err == nil {
		t.Fatal("expected SHA-1 to fail in EncryptOAEP")
	}
	if _, err := rsa.DecryptOAEP(sha1.New(), priv, []byte("ct"), nil); err == nil {
		t.Fatal("expected SHA-1 to fail in DecryptOAEP")
	}
}
