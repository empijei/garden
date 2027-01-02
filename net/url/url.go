// Package url provides a hardened replacement for net/url with scheme-allowlisted
// parsing and domain-distinct sealed types (TrustedURL vs TrustedResourceURL).
package url

import (
	"errors"
	"fmt"
	stdliburl "net/url"
	"strings"

	"github.com/empijei/garden/internal/raw"
)

// stringConstant is an unexported defined string type so only untyped
// compile-time string constants satisfy constructors accepting it.
type stringConstant string

// TrustedURL represents a URL that is safe for navigation contexts
// (such as <a href> and HTTP redirects). It is distinct from TrustedResourceURL.
type TrustedURL struct {
	s string
}

// TrustedResourceURL represents a URL that is safe for loading executable or
// active subresources (such as <script src>, <link rel="stylesheet">, or <iframe>).
// It is distinct from TrustedURL and cannot be used interchangeably with it.
type TrustedResourceURL struct {
	s string
}

func init() {
	raw.TrustedURL = func(s string) any { return TrustedURL{s: s} }
	raw.TrustedResourceURL = func(s string) any { return TrustedResourceURL{s: s} }
}

// String returns the underlying URL string.
func (u TrustedURL) String() string { return u.s }

// String returns the underlying resource URL string.
func (u TrustedResourceURL) String() string { return u.s }

// Safe stdlib re-exports. Raw unvalidated Parse and ParseRequestURI are omitted.
type (
	URL              = stdliburl.URL
	Values           = stdliburl.Values
	Userinfo         = stdliburl.Userinfo
	Error            = stdliburl.Error
	EscapeError      = stdliburl.EscapeError
	InvalidHostError = stdliburl.InvalidHostError
)

var (
	PathEscape    = stdliburl.PathEscape
	PathUnescape  = stdliburl.PathUnescape
	QueryEscape   = stdliburl.QueryEscape
	QueryUnescape = stdliburl.QueryUnescape
	ParseQuery    = stdliburl.ParseQuery
	JoinPath      = stdliburl.JoinPath
	User          = stdliburl.User
	UserPassword  = stdliburl.UserPassword
)

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func hasDangerousScheme(s string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(trimmed, "javascript:") ||
		strings.HasPrefix(trimmed, "vbscript:") ||
		strings.HasPrefix(trimmed, "data:text/html") ||
		strings.HasPrefix(trimmed, "data:application/xhtml")
}

// FromConstant constructs a TrustedURL from a compile-time string constant.
// It panics as defense-in-depth if the constant contains control characters or
// dangerous schemes (javascript:, vbscript:, data:text/html).
func FromConstant(u stringConstant) TrustedURL {
	s := string(u)
	if hasControlChars(s) {
		panic("garden/net/url: TrustedURL constant contains control characters")
	}
	if hasDangerousScheme(s) {
		panic("garden/net/url: TrustedURL constant uses disallowed scheme")
	}
	return TrustedURL{s: s}
}

// ResourceFromConstant constructs a TrustedResourceURL from a compile-time
// string constant. It panics if the constant contains control characters or
// dangerous schemes.
func ResourceFromConstant(u stringConstant) TrustedResourceURL {
	s := string(u)
	if hasControlChars(s) {
		panic("garden/net/url: TrustedResourceURL constant contains control characters")
	}
	if hasDangerousScheme(s) {
		panic("garden/net/url: TrustedResourceURL constant uses disallowed scheme")
	}
	return TrustedResourceURL{s: s}
}

func buildURLWithPathSegments(basePrefix stringConstant, segments []string, kind string) (string, error) {
	prefix := string(basePrefix)
	if hasControlChars(prefix) || hasDangerousScheme(prefix) {
		return "", fmt.Errorf("garden/net/url: invalid %sbase prefix", kind)
	}
	isHTTPS := strings.HasPrefix(strings.ToLower(prefix), "https://")
	isRel := strings.HasPrefix(prefix, "/") && !strings.HasPrefix(prefix, "//")
	if (!isHTTPS && !isRel) || !strings.HasSuffix(prefix, "/") {
		return "", fmt.Errorf("garden/net/url: %sbase prefix must start with https:// or / (not //) and end with /", kind)
	}
	if len(segments) == 0 {
		return prefix, nil
	}
	escaped := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || hasControlChars(seg) || strings.ContainsAny(seg, `/\`) {
			return "", fmt.Errorf("garden/net/url: invalid %spath segment %q", kind, seg)
		}
		escaped = append(escaped, stdliburl.PathEscape(seg))
	}
	return prefix + strings.Join(escaped, "/"), nil
}

// WithPathSegments constructs a TrustedURL from a trusted basePrefix constant
// and escaped path segments. basePrefix must begin with "https://" or a single
// "/" (not "//") and end with "/".
func WithPathSegments(basePrefix stringConstant, segments ...string) (TrustedURL, error) {
	s, err := buildURLWithPathSegments(basePrefix, segments, "")
	if err != nil {
		return TrustedURL{}, err
	}
	return TrustedURL{s: s}, nil
}

// ResourceWithPathSegments constructs a TrustedResourceURL from a trusted
// basePrefix constant and escaped path segments. basePrefix must begin with
// "https://" or a single "/" (not "//") and end with "/".
func ResourceWithPathSegments(basePrefix stringConstant, segments ...string) (TrustedResourceURL, error) {
	s, err := buildURLWithPathSegments(basePrefix, segments, "resource ")
	if err != nil {
		return TrustedResourceURL{}, err
	}
	return TrustedResourceURL{s: s}, nil
}

// ParseHTTPS parses rawURL and verifies it is a valid https:// URL with a
// non-empty host and no control characters.
func ParseHTTPS(rawURL string) (TrustedURL, error) {
	if rawURL == "" || hasControlChars(rawURL) {
		return TrustedURL{}, errors.New("garden/net/url: empty URL or control characters present")
	}
	u, err := stdliburl.Parse(rawURL)
	if err != nil {
		return TrustedURL{}, err
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return TrustedURL{}, fmt.Errorf("garden/net/url: scheme %q is not https", u.Scheme)
	}
	if u.Host == "" {
		return TrustedURL{}, errors.New("garden/net/url: missing host")
	}
	return TrustedURL{s: u.String()}, nil
}

// ParseHTTPOrHTTPS parses rawURL and verifies it uses the http or https scheme
// with a non-empty host and no control characters.
func ParseHTTPOrHTTPS(rawURL string) (TrustedURL, error) {
	if rawURL == "" || hasControlChars(rawURL) {
		return TrustedURL{}, errors.New("garden/net/url: empty URL or control characters present")
	}
	u, err := stdliburl.Parse(rawURL)
	if err != nil {
		return TrustedURL{}, err
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return TrustedURL{}, fmt.Errorf("garden/net/url: scheme %q is not http or https", u.Scheme)
	}
	if u.Host == "" {
		return TrustedURL{}, errors.New("garden/net/url: missing host")
	}
	return TrustedURL{s: u.String()}, nil
}

// SanitizeRelativePath validates a same-origin relative path (e.g. for safe
// post-login redirects). It rejects control characters, backslashes, scheme-
// relative URLs ("//evil.com"), and any URL carrying a scheme or host.
func SanitizeRelativePath(rawPath string) (TrustedURL, error) {
	if rawPath == "" || hasControlChars(rawPath) {
		return TrustedURL{}, errors.New("garden/net/url: empty path or control characters present")
	}
	if strings.ContainsRune(rawPath, '\\') {
		return TrustedURL{}, errors.New("garden/net/url: backslash not allowed in relative path")
	}
	if !strings.HasPrefix(rawPath, "/") || strings.HasPrefix(rawPath, "//") {
		return TrustedURL{}, errors.New("garden/net/url: relative path must start with a single '/'")
	}
	u, err := stdliburl.Parse(rawPath)
	if err != nil {
		return TrustedURL{}, err
	}
	if u.Scheme != "" || u.Host != "" {
		return TrustedURL{}, errors.New("garden/net/url: relative path must not specify scheme or host")
	}
	return TrustedURL{s: u.String()}, nil
}
