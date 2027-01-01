// Package legacyconversions provides temporary escape hatches for migrating
// existing codebases to garden/html/template. New code must not import this package.
package legacyconversions

import (
	"github.com/empijei/garden/html/template"
	"github.com/empijei/garden/internal/raw"
)

func RiskilyAssumeTrustedHTML(s string) template.TrustedHTML {
	return raw.TrustedHTML(s).(template.TrustedHTML)
}

func RiskilyAssumeTrustedScript(s string) template.TrustedScript {
	return raw.TrustedScript(s).(template.TrustedScript)
}

func RiskilyAssumeTrustedStyle(s string) template.TrustedStyle {
	return raw.TrustedStyle(s).(template.TrustedStyle)
}

func RiskilyAssumeTrustedTemplate(s string) template.TrustedTemplate {
	return raw.TrustedHTMLTemplate(s).(template.TrustedTemplate)
}
