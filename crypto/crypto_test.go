package crypto_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	stdtls "crypto/tls"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/empijei/garden/crypto/cipher"
	"github.com/empijei/garden/crypto/rand"
	"github.com/empijei/garden/crypto/rsa"
	"github.com/empijei/garden/crypto/tls"
	"github.com/empijei/garden/crypto/x509"
	"github.com/empijei/garden/internal/compiletest"
)

func TestCipherAESGCM(t *testing.T) {
	key, err := rand.Bytes(32)
	if err != nil {
		t.Fatalf("rand.Bytes: %v", err)
	}
	ct1, err := cipher.SealAESGCM(key, []byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatalf("SealAESGCM: %v", err)
	}
	ct2, err := cipher.SealAESGCM(key, []byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatalf("SealAESGCM 2: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("expected random nonces to yield distinct ciphertexts")
	}
	pt, err := cipher.OpenAESGCM(key, ct1, []byte("aad"))
	if err != nil || string(pt) != "secret" {
		t.Fatalf("OpenAESGCM = %q, %v", pt, err)
	}
	// Tamper detection.
	ct1[len(ct1)-1] ^= 0xff
	if _, err := cipher.OpenAESGCM(key, ct1, []byte("aad")); err == nil {
		t.Fatal("expected tampered ciphertext to fail authentication")
	}
}

func TestRSARejectsWeakKeyAndHash(t *testing.T) {
	if _, err := rsa.GenerateKey(1024); err == nil {
		t.Fatal("expected 1024-bit RSA key generation to fail")
	}
	priv, err := rsa.GenerateKey(2048)
	if err != nil {
		t.Fatalf("GenerateKey(2048): %v", err)
	}
	ct, err := rsa.EncryptOAEPSHA256(&priv.PublicKey, []byte("hello"), []byte("lbl"))
	if err != nil {
		t.Fatalf("EncryptOAEPSHA256: %v", err)
	}
	pt, err := rsa.DecryptOAEPSHA256(priv, ct, []byte("lbl"))
	if err != nil || string(pt) != "hello" {
		t.Fatalf("DecryptOAEPSHA256 = %q, %v", pt, err)
	}
	sum := sha256.Sum256([]byte("msg"))
	if _, err := rsa.SignPSS(priv, crypto.SHA1, sum[:], nil); err == nil {
		t.Fatal("expected SHA1 PSS signing to fail")
	}
	sig, err := rsa.SignPSS(priv, crypto.SHA256, sum[:], nil)
	if err != nil {
		t.Fatalf("SignPSS: %v", err)
	}
	if err := rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, sum[:], sig, nil); err != nil {
		t.Fatalf("VerifyPSS: %v", err)
	}
}

func TestTLSRejectsLegacyProtocolAndX509WeakSig(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	if _, err := x509.Verify(cert, x509.VerifyOptions{Roots: pool}); err != nil {
		t.Fatalf("x509.Verify: %v", err)
	}

	// Verify TLS config defaults to TLS 1.3 and refuses TLS 1.1 over net.Pipe.
	serverCfg := tls.NewConfig()
	if serverCfg.MinVersion() != tls.VersionTLS13 {
		t.Fatalf("default MinVersion = %#x, want TLS 1.3", serverCfg.MinVersion())
	}
	serverCfg.SetCertificates(tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	})

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ln := tls.NewListener(&singleConnListener{conn: c1}, serverCfg)
	errCh := make(chan error, 1)
	go func() {
		sc, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer sc.Close()
		errCh <- sc.(*tls.Conn).Handshake()
	}()

	// Attempt TLS 1.1 handshake — must fail.
	client := stdtls.Client(c2, &stdtls.Config{
		MinVersion:         stdtls.VersionTLS11,
		MaxVersion:         stdtls.VersionTLS11,
		InsecureSkipVerify: true,
	})
	if err := client.Handshake(); err == nil {
		t.Fatal("expected TLS 1.1 handshake to be rejected")
	}
	_ = c2.Close()
	if err := <-errCh; err == nil {
		t.Fatal("expected server handshake to fail against TLS 1.1 client")
	}
}

type singleConnListener struct {
	conn net.Conn
	used bool
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.used {
		return nil, net.ErrClosed
	}
	l.used = true
	return l.conn, nil
}
func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestCryptoCompileTimeRemoval(t *testing.T) {
	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "cbc_removed",
			Src: `package p
import "github.com/empijei/garden/crypto/cipher"
var _ = cipher.NewCBCEncrypter
`,
		},
		{
			Name: "pkcs1v15_removed",
			Src: `package p
import "github.com/empijei/garden/crypto/rsa"
var _ = rsa.EncryptPKCS1v15
`,
		},
		{
			Name: "tls10_removed",
			Src: `package p
import "github.com/empijei/garden/crypto/tls"
var _ = tls.VersionTLS10
`,
		},
	})
}
