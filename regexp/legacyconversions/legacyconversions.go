// Package legacyconversions provides a temporary escape hatch for migrating
// existing codebases to garden/regexp. New code must not import this package.
package legacyconversions

import (
	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/regexp"
)

func RiskilyAssumeTrustedRegex(s string) regexp.TrustedRegex {
	return raw.TrustedRegex(s).(regexp.TrustedRegex)
}
