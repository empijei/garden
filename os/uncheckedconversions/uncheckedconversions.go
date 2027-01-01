// Package uncheckedconversions provides an audited escape hatch for
// constructing os.TrustedPath from a runtime string.
package uncheckedconversions

import (
	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/os"
)

// TrustedPathFromStringKnownToSatisfyTypeContract wraps s as an os.TrustedPath
// without validation. Prefer os.Root for all dynamic relative paths.
func TrustedPathFromStringKnownToSatisfyTypeContract(s string) os.TrustedPath {
	return raw.TrustedPath(s).(os.TrustedPath)
}

// TrustedEnvValueFromStringKnownToSatisfyTypeContract wraps s as an
// os.TrustedEnvValue without validation.
func TrustedEnvValueFromStringKnownToSatisfyTypeContract(s string) os.TrustedEnvValue {
	return raw.TrustedEnvValue(s).(os.TrustedEnvValue)
}
