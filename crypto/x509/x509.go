// Package x509 provides a hardened replacement for crypto/x509 rejecting weak
// signature algorithms (MD5, SHA1, DSA) and RSA keys smaller than 2048 bits.
// Legacy RFC 1423 encrypted PEM helpers are omitted.
package x509

import (
	"crypto/rand"
	"crypto/rsa"
	stdx509 "crypto/x509"
	"errors"
	"fmt"
)

type (
	Certificate        = stdx509.Certificate
	CertPool           = stdx509.CertPool
	VerifyOptions      = stdx509.VerifyOptions
	SignatureAlgorithm = stdx509.SignatureAlgorithm
	KeyUsage           = stdx509.KeyUsage
	ExtKeyUsage        = stdx509.ExtKeyUsage
	PublicKeyAlgorithm = stdx509.PublicKeyAlgorithm
)

// Strong signature algorithms only. MD5WithRSA, SHA1WithRSA, DSAWith*, and
// ECDSAWithSHA1 are intentionally omitted.
const (
	SHA256WithRSA    = stdx509.SHA256WithRSA
	SHA384WithRSA    = stdx509.SHA384WithRSA
	SHA512WithRSA    = stdx509.SHA512WithRSA
	ECDSAWithSHA256  = stdx509.ECDSAWithSHA256
	ECDSAWithSHA384  = stdx509.ECDSAWithSHA384
	ECDSAWithSHA512  = stdx509.ECDSAWithSHA512
	SHA256WithRSAPSS = stdx509.SHA256WithRSAPSS
	SHA384WithRSAPSS = stdx509.SHA384WithRSAPSS
	SHA512WithRSAPSS = stdx509.SHA512WithRSAPSS
	PureEd25519      = stdx509.PureEd25519

	KeyUsageDigitalSignature = stdx509.KeyUsageDigitalSignature
	KeyUsageKeyEncipherment  = stdx509.KeyUsageKeyEncipherment
	KeyUsageCertSign         = stdx509.KeyUsageCertSign
	KeyUsageCRLSign          = stdx509.KeyUsageCRLSign

	ExtKeyUsageServerAuth = stdx509.ExtKeyUsageServerAuth
	ExtKeyUsageClientAuth = stdx509.ExtKeyUsageClientAuth
)

var (
	NewCertPool           = stdx509.NewCertPool
	SystemCertPool        = stdx509.SystemCertPool
	ParseCertificate      = stdx509.ParseCertificate
	ParseCertificates     = stdx509.ParseCertificates
	ParsePKCS8PrivateKey  = stdx509.ParsePKCS8PrivateKey
	MarshalPKCS8PrivateKey = stdx509.MarshalPKCS8PrivateKey
	ParsePKIXPublicKey    = stdx509.ParsePKIXPublicKey
	MarshalPKIXPublicKey  = stdx509.MarshalPKIXPublicKey
)

// IsWeakSignatureAlgorithm reports whether alg uses MD5, SHA-1, or DSA.
func IsWeakSignatureAlgorithm(alg SignatureAlgorithm) bool {
	switch alg {
	case stdx509.MD2WithRSA, stdx509.MD5WithRSA, stdx509.SHA1WithRSA,
		stdx509.DSAWithSHA1, stdx509.DSAWithSHA256, stdx509.ECDSAWithSHA1:
		return true
	}
	return false
}

// Verify verifies cert against opts after rejecting weak signature algorithms
// and undersized RSA public keys (< 2048 bits) on the leaf and every
// intermediate certificate in each verified chain.
func Verify(cert *Certificate, opts VerifyOptions) ([][]*Certificate, error) {
	if cert == nil {
		return nil, errors.New("garden/crypto/x509: nil certificate")
	}
	if IsWeakSignatureAlgorithm(cert.SignatureAlgorithm) {
		return nil, fmt.Errorf("garden/crypto/x509: weak signature algorithm %v is rejected", cert.SignatureAlgorithm)
	}
	if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok && pub.N.BitLen() < 2048 {
		return nil, fmt.Errorf("garden/crypto/x509: RSA key size %d bits is below minimum 2048", pub.N.BitLen())
	}
	chains, err := cert.Verify(opts)
	if err != nil {
		return nil, err
	}
	validChains := make([][]*Certificate, 0, len(chains))
	var firstErr error
	for _, chain := range chains {
		chainErr := validateChain(chain)
		if chainErr == nil {
			validChains = append(validChains, chain)
		} else if firstErr == nil {
			firstErr = chainErr
		}
	}
	if len(validChains) == 0 {
		return nil, firstErr
	}
	return validChains, nil
}

func validateChain(chain []*Certificate) error {
	// Check leaf and all intermediates (excluding self-signed trust anchor at the end
	// when len(chain) > 1, since legacy root CAs may carry SHA-1 self-signatures).
	limit := len(chain)
	if limit > 1 {
		limit--
	}
	for i := 0; i < limit; i++ {
		c := chain[i]
		if IsWeakSignatureAlgorithm(c.SignatureAlgorithm) {
			return fmt.Errorf("garden/crypto/x509: chain cert %q uses weak signature algorithm %v", c.Subject.CommonName, c.SignatureAlgorithm)
		}
		if pub, ok := c.PublicKey.(*rsa.PublicKey); ok && pub.N.BitLen() < 2048 {
			return fmt.Errorf("garden/crypto/x509: chain cert %q RSA key size %d bits is below minimum 2048", c.Subject.CommonName, pub.N.BitLen())
		}
	}
	return nil
}

// CreateCertificate creates a certificate using crypto/rand.Reader after
// rejecting weak signature algorithms and RSA keys smaller than 2048 bits.
func CreateCertificate(template, parent *Certificate, pub, priv any) ([]byte, error) {
	if template == nil || parent == nil {
		return nil, errors.New("garden/crypto/x509: nil template or parent")
	}
	if template.SignatureAlgorithm != 0 && IsWeakSignatureAlgorithm(template.SignatureAlgorithm) {
		return nil, fmt.Errorf("garden/crypto/x509: weak signature algorithm %v is forbidden", template.SignatureAlgorithm)
	}
	if rpub, ok := pub.(*rsa.PublicKey); ok && rpub.N.BitLen() < 2048 {
		return nil, fmt.Errorf("garden/crypto/x509: RSA key size %d bits is below minimum 2048", rpub.N.BitLen())
	}
	if rpriv, ok := priv.(*rsa.PrivateKey); ok && rpriv.N.BitLen() < 2048 {
		return nil, fmt.Errorf("garden/crypto/x509: RSA signing key size %d bits is below minimum 2048", rpriv.N.BitLen())
	}
	return stdx509.CreateCertificate(rand.Reader, template, parent, pub, priv)
}
