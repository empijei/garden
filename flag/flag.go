// Package flag provides a hardened replacement for flag that re-exports safe
// stdlib flag APIs and adds SafeString / SafeEnum options rejecting invalid
// UTF-8, NUL bytes, ASCII control characters, and oversized values.
package flag

import (
	"errors"
	stdflag "flag"
	"fmt"
	"slices"
	"unicode/utf8"
)

type stringConstant string

// DefaultMaxSafeStringLen is the default maximum byte length for SafeStringValue.
const DefaultMaxSafeStringLen = 4096

// Safe stdlib re-exports.
type (
	Flag          = stdflag.Flag
	FlagSet       = stdflag.FlagSet
	Value         = stdflag.Value
	Getter        = stdflag.Getter
	ErrorHandling = stdflag.ErrorHandling
)

const (
	ContinueOnError = stdflag.ContinueOnError
	ExitOnError     = stdflag.ExitOnError
	PanicOnError    = stdflag.PanicOnError
)

var (
	ErrHelp       = stdflag.ErrHelp
	CommandLine   = stdflag.CommandLine
	Usage         = stdflag.Usage
	NewFlagSet    = stdflag.NewFlagSet
	Parse         = stdflag.Parse
	Parsed        = stdflag.Parsed
	Arg           = stdflag.Arg
	Args          = stdflag.Args
	NArg          = stdflag.NArg
	NFlag         = stdflag.NFlag
	Bool          = stdflag.Bool
	BoolVar       = stdflag.BoolVar
	Int           = stdflag.Int
	IntVar        = stdflag.IntVar
	Int64         = stdflag.Int64
	Int64Var      = stdflag.Int64Var
	Uint          = stdflag.Uint
	UintVar       = stdflag.UintVar
	Uint64        = stdflag.Uint64
	Uint64Var     = stdflag.Uint64Var
	Float64       = stdflag.Float64
	Float64Var    = stdflag.Float64Var
	Duration      = stdflag.Duration
	DurationVar   = stdflag.DurationVar
	String        = stdflag.String
	StringVar     = stdflag.StringVar
	TextVar       = stdflag.TextVar
	Func          = stdflag.Func
	Visit         = stdflag.Visit
	VisitAll      = stdflag.VisitAll
	Lookup        = stdflag.Lookup
	Set           = stdflag.Set
	PrintDefaults = stdflag.PrintDefaults
)

// ValidateSafeString validates that s is valid UTF-8, contains no NUL or ASCII
// control characters (0x00–0x1f, 0x7f), and does not exceed maxLen bytes.
func ValidateSafeString(s string, maxLen int) error {
	if maxLen <= 0 {
		maxLen = DefaultMaxSafeStringLen
	}
	if len(s) > maxLen {
		return fmt.Errorf("garden/flag: string length %d exceeds maximum %d", len(s), maxLen)
	}
	if !utf8.ValidString(s) {
		return errors.New("garden/flag: invalid UTF-8 sequence")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("garden/flag: disallowed control character 0x%02x", c)
		}
	}
	return nil
}

// SafeStringValue is a sealed flag.Getter that rejects invalid UTF-8, NUL
// bytes, ASCII control characters, oversized inputs, and (when configured via
// SafeEnum) values outside an explicit allowlist.
type SafeStringValue struct {
	s       string
	maxLen  int
	allowed []string
}

// SafeStringFromConstant constructs a validated SafeStringValue from a
// compile-time string constant. It panics if the constant violates safety checks.
func SafeStringFromConstant(v stringConstant) SafeStringValue {
	s := string(v)
	if err := ValidateSafeString(s, DefaultMaxSafeStringLen); err != nil {
		panic(err)
	}
	return SafeStringValue{s: s, maxLen: DefaultMaxSafeStringLen}
}

// String implements flag.Value.
func (v *SafeStringValue) String() string {
	if v == nil {
		return ""
	}
	return v.s
}

// Get implements flag.Getter.
func (v *SafeStringValue) Get() any {
	if v == nil {
		return ""
	}
	return v.s
}

// Set validates raw and stores it on v.
func (v *SafeStringValue) Set(raw string) error {
	if v == nil {
		return errors.New("garden/flag: nil SafeStringValue")
	}
	maxLen := v.maxLen
	if maxLen <= 0 {
		maxLen = DefaultMaxSafeStringLen
	}
	if err := ValidateSafeString(raw, maxLen); err != nil {
		return err
	}
	if len(v.allowed) > 0 && !slices.Contains(v.allowed, raw) {
		return fmt.Errorf("garden/flag: value %q is not one of %v", raw, v.allowed)
	}
	v.s = raw
	return nil
}

// SetMaxLen configures the maximum allowed byte length for v.
func (v *SafeStringValue) SetMaxLen(maxLen int) error {
	if maxLen <= 0 {
		return errors.New("garden/flag: maxLen must be positive")
	}
	v.maxLen = maxLen
	return nil
}

// SafeString defines a safe string flag on CommandLine with compile-time
// constant name, default value, and usage text.
func SafeString(name stringConstant, value stringConstant, usage stringConstant) *SafeStringValue {
	return SafeStringOn(CommandLine, name, value, usage)
}

// SafeStringVar defines a safe string flag on CommandLine bound to p.
func SafeStringVar(p *SafeStringValue, name stringConstant, value stringConstant, usage stringConstant) {
	SafeStringVarOn(CommandLine, p, name, value, usage)
}

// SafeEnum defines an allowlisted safe string flag on CommandLine.
func SafeEnum(name stringConstant, value stringConstant, allowed []string, usage stringConstant) *SafeStringValue {
	return SafeEnumOn(CommandLine, name, value, allowed, usage)
}

// SafeEnumVar defines an allowlisted safe string flag on CommandLine bound to p.
func SafeEnumVar(p *SafeStringValue, name stringConstant, value stringConstant, allowed []string, usage stringConstant) {
	SafeEnumVarOn(CommandLine, p, name, value, allowed, usage)
}

// SafeStringOn defines a safe string flag on fs.
func SafeStringOn(fs *FlagSet, name stringConstant, value stringConstant, usage stringConstant) *SafeStringValue {
	p := new(SafeStringValue)
	SafeStringVarOn(fs, p, name, value, usage)
	return p
}

// SafeStringVarOn defines a safe string flag on fs bound to p.
func SafeStringVarOn(fs *FlagSet, p *SafeStringValue, name stringConstant, value stringConstant, usage stringConstant) {
	*p = SafeStringFromConstant(value)
	fs.Var(p, string(name), string(usage))
}

// SafeEnumOn defines an allowlisted safe string flag on fs.
func SafeEnumOn(fs *FlagSet, name stringConstant, value stringConstant, allowed []string, usage stringConstant) *SafeStringValue {
	p := new(SafeStringValue)
	SafeEnumVarOn(fs, p, name, value, allowed, usage)
	return p
}

// SafeEnumVarOn defines an allowlisted safe string flag on fs bound to p.
func SafeEnumVarOn(fs *FlagSet, p *SafeStringValue, name stringConstant, value stringConstant, allowed []string, usage stringConstant) {
	def := string(value)
	if err := ValidateSafeString(def, DefaultMaxSafeStringLen); err != nil {
		panic(err)
	}
	if len(allowed) == 0 {
		panic("garden/flag: SafeEnum requires a non-empty allowlist")
	}
	if !slices.Contains(allowed, def) {
		panic(fmt.Sprintf("garden/flag: default value %q is not in allowlist %v", def, allowed))
	}
	cp := append([]string(nil), allowed...)
	*p = SafeStringValue{s: def, maxLen: DefaultMaxSafeStringLen, allowed: cp}
	fs.Var(p, string(name), string(usage))
}
