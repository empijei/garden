// Package raw provides internal constructor hooks used exclusively by
// legacyconversions and uncheckedconversions subpackages to construct
// domain-distinct sealed types without introducing circular imports.
package raw

var (
	TrustedSQL          func(string) any
	TrustedCommand      func(string) any
	TrustedURL          func(string) any
	TrustedResourceURL  func(string) any
	TrustedHTML         func(string) any
	TrustedScript       func(string) any
	TrustedStyle        func(string) any
	TrustedHTMLTemplate func(string) any
	TrustedTextTemplate func(string) any
	TrustedPath         func(string) any
	TrustedEnvValue     func(string) any
	TrustedRegex        func(string) any
)
