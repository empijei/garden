// Package legacyconversions provides temporary escape hatches for migrating
// existing codebases to garden/net/url. New code must not import this package.
package legacyconversions

import (
	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/net/url"
)

// RiskilyAssumeTrustedURL converts a runtime string into a TrustedURL.
// This bypasses compile-time and scheme safety guarantees and exists only for
// incremental migration debt.
func RiskilyAssumeTrustedURL(s string) url.TrustedURL {
	return raw.TrustedURL(s).(url.TrustedURL)
}

// RiskilyAssumeTrustedResourceURL converts a runtime string into a
// TrustedResourceURL. This bypasses compile-time safety guarantees and exists
// only for incremental migration debt.
func RiskilyAssumeTrustedResourceURL(s string) url.TrustedResourceURL {
	return raw.TrustedResourceURL(s).(url.TrustedResourceURL)
}
