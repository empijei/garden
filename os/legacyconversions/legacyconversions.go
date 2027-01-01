// Package legacyconversions provides a temporary escape hatch for migrating
// existing codebases to garden/os. New code must not import this package.
package legacyconversions

import (
	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/os"
)

// RiskilyAssumeTrustedPath converts a runtime string into an os.TrustedPath.
// Prefer os.Root for dynamic relative paths; this exists only for migration debt.
func RiskilyAssumeTrustedPath(s string) os.TrustedPath {
	return raw.TrustedPath(s).(os.TrustedPath)
}

// RiskilyAssumeTrustedEnvValue converts a runtime string into an os.TrustedEnvValue.
// Exists only for incremental migration debt.
func RiskilyAssumeTrustedEnvValue(s string) os.TrustedEnvValue {
	return raw.TrustedEnvValue(s).(os.TrustedEnvValue)
}
