// Package uncheckedconversions provides an audited escape hatch for
// constructing exec.TrustedCommand from a runtime string.
package uncheckedconversions

import (
	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/os/exec"
)

// TrustedCommandFromStringKnownToSatisfyTypeContract wraps s as an
// exec.TrustedCommand without validation. Callers must ensure s cannot be
// influenced by untrusted input.
func TrustedCommandFromStringKnownToSatisfyTypeContract(s string) exec.TrustedCommand {
	return raw.TrustedCommand(s).(exec.TrustedCommand)
}
