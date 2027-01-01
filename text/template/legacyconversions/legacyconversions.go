// Package legacyconversions provides a temporary escape hatch for migrating
// existing codebases to garden/text/template. New code must not import this package.
package legacyconversions

import (
	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/text/template"
)

func RiskilyAssumeTrustedTemplate(s string) template.TrustedTemplate {
	return raw.TrustedTextTemplate(s).(template.TrustedTemplate)
}
