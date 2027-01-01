// Package uncheckedconversions provides an audited escape hatch for
// constructing text/template.TrustedTemplate from a runtime string.
package uncheckedconversions

import (
	"github.com/empijei/garden/internal/raw"
	"github.com/empijei/garden/text/template"
)

func TrustedTemplateFromStringKnownToSatisfyTypeContract(s string) template.TrustedTemplate {
	return raw.TrustedTextTemplate(s).(template.TrustedTemplate)
}
