// Package uncheckedconversions provides an audited escape hatch for
// constructing regexp.TrustedRegex from a runtime string (capped in length).
package uncheckedconversions

import (
	"errors"

	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/regexp"
)

// MaxRuntimePatternLength caps runtime regex patterns constructed via this package.
const MaxRuntimePatternLength = 4096

// TrustedRegexFromStringKnownToSatisfyTypeContract wraps s as a
// regexp.TrustedRegex after enforcing MaxRuntimePatternLength.
func TrustedRegexFromStringKnownToSatisfyTypeContract(s string) (regexp.TrustedRegex, error) {
	if len(s) > MaxRuntimePatternLength {
		return regexp.TrustedRegex{}, errors.New("garden/regexp/uncheckedconversions: regex exceeds maximum length")
	}
	return raw.TrustedRegex(s).(regexp.TrustedRegex), nil
}
