// Package rsa provides a hardened replacement for crypto/rsa enforcing a
// minimum 2048-bit key size, OAEP encryption, and PSS signatures with SHA-256+.
// All PKCS#1 v1.5 encryption and signing functions are intentionally omitted.
package rsa

import (
	"crypto"
	"crypto/rand"
	stdrsa "crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
)

const (
	// MinKeyBits is the hard minimum RSA modulus size accepted by this package.
	MinKeyBits = 2048
	// RecommendedKeyBits is the recommended modulus size for new keys.
	RecommendedKeyBits = 3072
)

type (
	PublicKey  = stdrsa.PublicKey
	PrivateKey = stdrsa.PrivateKey
	OAEPOptions = stdrsa.OAEPOptions
	PSSOptions = stdrsa.PSSOptions
)

func checkKeySize(pub *PublicKey) error {
	if pub == nil {
		return errors.New("garden/crypto/rsa: nil public key")
	}
	if bits := pub.N.BitLen(); bits < MinKeyBits {
		return fmt.Errorf("garden/crypto/rsa: key size %d bits is below minimum %d", bits, MinKeyBits)
	}
	return nil
}

func checkHash(h crypto.Hash) error {
	switch h {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_384, crypto.SHA3_512:
		return nil
	default:
		return fmt.Errorf("garden/crypto/rsa: hash algorithm %v is forbidden; use SHA-256 or stronger", h)
	}
}

// GenerateKey generates an RSA key pair of at least MinKeyBits using crypto/rand.
func GenerateKey(bits int) (*PrivateKey, error) {
	if bits < MinKeyBits {
		return nil, fmt.Errorf("garden/crypto/rsa: requested key size %d is below minimum %d", bits, MinKeyBits)
	}
	return stdrsa.GenerateKey(rand.Reader, bits)
}

func checkOAEPQuality(h hash.Hash) error {
	if h == nil {
		return errors.New("garden/crypto/rsa: nil hash")
	}
	if h.Size() < 32 {
		return fmt.Errorf("garden/crypto/rsa: OAEP hash size %d bytes is below minimum 32 (use SHA-256 or stronger)", h.Size())
	}
	return nil
}

// EncryptOAEP encrypts msg with RSA-OAEP, rejecting keys smaller than MinKeyBits
// and hashes weaker than 256 bits.
func EncryptOAEP(h hash.Hash, pub *PublicKey, msg, label []byte) ([]byte, error) {
	if err := checkOAEPQuality(h); err != nil {
		return nil, err
	}
	if err := checkKeySize(pub); err != nil {
		return nil, err
	}
	return stdrsa.EncryptOAEP(h, rand.Reader, pub, msg, label)
}

// DecryptOAEP decrypts ciphertext with RSA-OAEP, rejecting keys smaller than MinKeyBits
// and hashes weaker than 256 bits.
func DecryptOAEP(h hash.Hash, priv *PrivateKey, ciphertext, label []byte) ([]byte, error) {
	if err := checkOAEPQuality(h); err != nil {
		return nil, err
	}
	if priv == nil {
		return nil, errors.New("garden/crypto/rsa: nil private key")
	}
	if err := checkKeySize(&priv.PublicKey); err != nil {
		return nil, err
	}
	return stdrsa.DecryptOAEP(h, rand.Reader, priv, ciphertext, label)
}

// EncryptOAEPSHA256 encrypts msg with RSA-OAEP-SHA256.
func EncryptOAEPSHA256(pub *PublicKey, msg, label []byte) ([]byte, error) {
	return EncryptOAEP(sha256.New(), pub, msg, label)
}

// DecryptOAEPSHA256 decrypts ciphertext with RSA-OAEP-SHA256.
func DecryptOAEPSHA256(priv *PrivateKey, ciphertext, label []byte) ([]byte, error) {
	return DecryptOAEP(sha256.New(), priv, ciphertext, label)
}

// SignPSS signs digest using RSA-PSS, rejecting weak keys and weak hashes.
func SignPSS(priv *PrivateKey, h crypto.Hash, digest []byte, opts *PSSOptions) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("garden/crypto/rsa: nil private key")
	}
	if err := checkKeySize(&priv.PublicKey); err != nil {
		return nil, err
	}
	if err := checkHash(h); err != nil {
		return nil, err
	}
	return stdrsa.SignPSS(rand.Reader, priv, h, digest, opts)
}

// VerifyPSS verifies an RSA-PSS signature, rejecting weak keys and weak hashes.
func VerifyPSS(pub *PublicKey, h crypto.Hash, digest, sig []byte, opts *PSSOptions) error {
	if err := checkKeySize(pub); err != nil {
		return err
	}
	if err := checkHash(h); err != nil {
		return err
	}
	return stdrsa.VerifyPSS(pub, h, digest, sig, opts)
}
