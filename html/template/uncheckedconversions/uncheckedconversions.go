// Package uncheckedconversions provides audited escape hatches for constructing
// garden/html/template sealed types from runtime strings known to satisfy their
// respective type contracts.
package uncheckedconversions

import (
	"github.com/empijei/garden/html/template"
	"github.com/empijei/garden/internal/raw"
)

func TrustedHTMLFromStringKnownToSatisfyTypeContract(s string) template.TrustedHTML {
	return raw.TrustedHTML(s).(template.TrustedHTML)
}

func TrustedScriptFromStringKnownToSatisfyTypeContract(s string) template.TrustedScript {
	return raw.TrustedScript(s).(template.TrustedScript)
}

func TrustedStyleFromStringKnownToSatisfyTypeContract(s string) template.TrustedStyle {
	return raw.TrustedStyle(s).(template.TrustedStyle)
}

func TrustedTemplateFromStringKnownToSatisfyTypeContract(s string) template.TrustedTemplate {
	return raw.TrustedHTMLTemplate(s).(template.TrustedTemplate)
}
