// Package legacyconversions provides a temporary escape hatch for migrating
// existing codebases to garden/os/exec. New code must not import this package.
package legacyconversions

import (
	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/os/exec"
)

// RiskilyAssumeTrustedCommand converts a runtime string into an
// exec.TrustedCommand. Exists only for incremental migration debt.
func RiskilyAssumeTrustedCommand(s string) exec.TrustedCommand {
	return raw.TrustedCommand(s).(exec.TrustedCommand)
}
