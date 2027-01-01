// Package uncheckedconversions provides audited escape hatches for constructing
// TrustedURL and TrustedResourceURL from runtime strings known to satisfy the
// type contract. Use only when compile-time constants or safe parsers cannot apply.
package uncheckedconversions

import (
	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/net/url"
)

// TrustedURLFromStringKnownToSatisfyTypeContract wraps s as a TrustedURL
// without validation. Callers must ensure s cannot carry javascript:/vbscript:
// or untrusted redirect targets.
func TrustedURLFromStringKnownToSatisfyTypeContract(s string) url.TrustedURL {
	return raw.TrustedURL(s).(url.TrustedURL)
}

// TrustedResourceURLFromStringKnownToSatisfyTypeContract wraps s as a
// TrustedResourceURL without validation. Callers must ensure s is a strictly
// trusted resource origin/path.
func TrustedResourceURLFromStringKnownToSatisfyTypeContract(s string) url.TrustedResourceURL {
	return raw.TrustedResourceURL(s).(url.TrustedResourceURL)
}
