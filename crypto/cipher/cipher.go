// Package cipher provides an AEAD-only replacement for crypto/cipher.
// Unauthenticated modes (CBC, CFB, OFB, CTR, Stream) are intentionally omitted.
package cipher

import (
	"crypto/aes"
	stdcipher "crypto/cipher"
	"errors"
)

type (
	AEAD  = stdcipher.AEAD
	Block = stdcipher.Block
)

var (
	NewGCM                = stdcipher.NewGCM
	NewGCMWithRandomNonce = stdcipher.NewGCMWithRandomNonce
)

// NewAESGCM constructs an AES-GCM AEAD with randomly generated nonces prepended
// to each ciphertext (preventing accidental nonce reuse). key must be 16, 24, or 32 bytes.
func NewAESGCM(key []byte) (AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return stdcipher.NewGCMWithRandomNonce(blk)
}

// SealAESGCM encrypts and authenticates plaintext with a fresh random 96-bit
// nonce prepended to the returned ciphertext.
func SealAESGCM(key, plaintext, aad []byte) ([]byte, error) {
	aead, err := NewAESGCM(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nil, plaintext, aad), nil
}

// OpenAESGCM decrypts and verifies ciphertext produced by SealAESGCM or
// NewAESGCM.
func OpenAESGCM(key, ciphertext, aad []byte) ([]byte, error) {
	aead, err := NewAESGCM(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < aead.Overhead() {
		return nil, errors.New("garden/crypto/cipher: ciphertext too short")
	}
	return aead.Open(nil, nil, ciphertext, aad)
}
