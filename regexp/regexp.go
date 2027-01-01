// Package regexp provides a hardened replacement for regexp requiring
// TrustedRegex values built from compile-time constants (or QuoteMeta literals)
// to prevent dynamic regular-expression compilation DoS.
package regexp

import (
	stdre "regexp"

	"github.com/empijei/garden/internal/raw"
)

type stringConstant string

// TrustedRegex represents a regular expression pattern from a compile-time
// constant, escaped literal, or explicitly audited escape hatch.
type TrustedRegex struct {
	s string
}

func init() {
	raw.TrustedRegex = func(s string) any { return TrustedRegex{s: s} }
}

func (r TrustedRegex) String() string { return r.s }

// FromConstant constructs a TrustedRegex from a compile-time string literal.
func FromConstant(pattern stringConstant) TrustedRegex {
	return TrustedRegex{s: string(pattern)}
}

// FromLiteral returns a TrustedRegex matching the exact literal text s.
func FromLiteral(s string) TrustedRegex {
	return TrustedRegex{s: stdre.QuoteMeta(s)}
}

type Regexp = stdre.Regexp

var QuoteMeta = stdre.QuoteMeta

func Compile(expr TrustedRegex) (*Regexp, error)      { return stdre.Compile(expr.s) }
func MustCompile(expr TrustedRegex) *Regexp           { return stdre.MustCompile(expr.s) }
func CompilePOSIX(expr TrustedRegex) (*Regexp, error) { return stdre.CompilePOSIX(expr.s) }
func Match(expr TrustedRegex, b []byte) (bool, error) { return stdre.Match(expr.s, b) }
func MatchString(expr TrustedRegex, s string) (bool, error) {
	return stdre.MatchString(expr.s, s)
}
