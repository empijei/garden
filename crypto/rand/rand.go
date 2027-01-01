// Package rand re-exports Go's cryptographic random number generator as the
// sole approved randomness package in garden.
package rand

import (
	stdrand "crypto/rand"
	"math/big"
)

var (
	Reader = stdrand.Reader
	Read   = stdrand.Read
	Text   = stdrand.Text
)

// Bytes returns n cryptographically random bytes.
func Bytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := stdrand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Int returns a uniform random value in [0, max) using crypto/rand.Reader.
func Int(max *big.Int) (*big.Int, error) {
	return stdrand.Int(stdrand.Reader, max)
}

// Prime returns a random prime of the given bit length using crypto/rand.Reader.
func Prime(bits int) (*big.Int, error) {
	return stdrand.Prime(stdrand.Reader, bits)
}
