// Package html re-exports the safe HTML escaping helpers from the stdlib html package.
package html

import stdhtml "html"

var (
	EscapeString   = stdhtml.EscapeString
	UnescapeString = stdhtml.UnescapeString
)
