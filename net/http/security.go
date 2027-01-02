package http

import (
	"errors"
	"fmt"
	"net"
	stdhttp "net/http"
	"strconv"
	"strings"
	"sync"
)

var (
	// ErrResourceIsolation is returned by ResourceIsolation.Check when a
	// cross-site subresource request is rejected by the Fetch Metadata
	// Resource Isolation Policy.
	ErrResourceIsolation = errors.New("garden/net/http: cross-site request blocked by Fetch Metadata Resource Isolation Policy")

	// ErrFramingIsolation is returned by ResourceIsolation.Check when a
	// cross-origin framing request is rejected by the Fetch Metadata Framing
	// Isolation Policy.
	ErrFramingIsolation = errors.New("garden/net/http: cross-origin framing request blocked by Fetch Metadata Framing Isolation Policy")

	// ErrMalformedHost is returned by HostValidation.Check when the Host header
	// is missing on HTTP/1.1+, duplicated, or syntactically invalid.
	ErrMalformedHost = errors.New("garden/net/http: malformed or missing Host header")

	// ErrInvalidHost is returned by HostValidation.Check when r.Host does not
	// match the configured hostname allowlist.
	ErrInvalidHost = errors.New("garden/net/http: Host header is not allowlisted")

	// ErrInvalidOriginScopedCookie is returned by SetOriginScopedCookie when a
	// cookie violates __Host- origin-scoping invariants.
	ErrInvalidOriginScopedCookie = errors.New("garden/net/http: invalid origin-scoped cookie")
)

// ResourceIsolation is an HTTP middleware modeled on http.CrossOriginProtection
// that enforces Fetch Metadata Resource Isolation Policy and Fetch Metadata
// Framing Isolation Policy across all HTTP methods (including GET and HEAD).
//
// The zero value of ResourceIsolation is valid and enforces both policies by
// default:
//   - Requests without Sec-Fetch-Site (non-browser / legacy clients) are allowed.
//   - Same-origin and user-initiated ("none") requests are allowed.
//   - Cross-origin framing requests (Sec-Fetch-Dest: iframe, frame, embed,
//     object, fencedframe) are rejected unless matched by AllowFramingPattern
//     or framing isolation is disabled.
//   - Same-site non-framing requests are allowed.
//   - Cross-site requests are allowed only for simple top-level navigations
//     (GET/HEAD with Sec-Fetch-Mode: navigate and non-framing Sec-Fetch-Dest),
//     or routes exempted via AddInsecureBypassPattern.
type ResourceIsolation struct {
	mu             sync.RWMutex
	disableFraming bool
	reportOnly     bool
	allowFraming   *ServeMux
	bypass         *ServeMux
	onViolation    func(r *Request, err error)
}

// NewResourceIsolation returns a ResourceIsolation middleware enforcing both
// Fetch Metadata Resource Isolation and Framing Isolation by default.
func NewResourceIsolation() *ResourceIsolation {
	return &ResourceIsolation{}
}

// SetFramingIsolation enables or disables the Fetch Metadata Framing Isolation
// Policy check (enabled by default).
func (ri *ResourceIsolation) SetFramingIsolation(enabled bool) {
	ri.mu.Lock()
	defer ri.mu.Unlock()
	ri.disableFraming = !enabled
}

// SetReportOnly toggles Report-Only mode so Fetch Metadata violations are
// reported via SetOnViolation without blocking requests.
func (ri *ResourceIsolation) SetReportOnly(enabled bool) {
	ri.mu.Lock()
	defer ri.mu.Unlock()
	ri.reportOnly = enabled
}

// SetOnViolation registers an optional callback invoked whenever a request
// violates Resource or Framing Isolation (in both enforcing and Report-Only modes).
func (ri *ResourceIsolation) SetOnViolation(fn func(r *Request, err error)) {
	ri.mu.Lock()
	defer ri.mu.Unlock()
	ri.onViolation = fn
}

// AllowFramingPattern exempts requests matching pattern from Framing Isolation
// (for endpoints intentionally embedded in cross-origin frames alongside
// matching frame-ancestors CSP configuration).
func (ri *ResourceIsolation) AllowFramingPattern(pattern string) {
	ri.mu.Lock()
	defer ri.mu.Unlock()
	if ri.allowFraming == nil {
		ri.allowFraming = NewServeMux()
	}
	ri.allowFraming.HandleFunc(pattern, func(ResponseWriter, *Request) {})
}

// AddInsecureBypassPattern exempts requests matching pattern from Resource and
// Framing Isolation (e.g., public unauthenticated resources or CORS endpoints).
func (ri *ResourceIsolation) AddInsecureBypassPattern(pattern string) {
	ri.mu.Lock()
	defer ri.mu.Unlock()
	if ri.bypass == nil {
		ri.bypass = NewServeMux()
	}
	ri.bypass.HandleFunc(pattern, func(ResponseWriter, *Request) {})
}

func isFramingDest(dest string) bool {
	switch dest {
	case "iframe", "frame", "embed", "object", "fencedframe":
		return true
	default:
		return false
	}
}

// Check evaluates r against the Fetch Metadata Resource Isolation and Framing
// Isolation policies.
func (ri *ResourceIsolation) Check(r *Request) error {
	ri.mu.RLock()
	disableFraming := ri.disableFraming
	allowFraming := ri.allowFraming
	bypass := ri.bypass
	ri.mu.RUnlock()

	if bypass != nil {
		if _, pattern := bypass.Handler(r); pattern != "" {
			return nil
		}
	}

	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if site == "" || site == "same-origin" || site == "none" {
		return nil
	}

	mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))

	// Framing Isolation Policy: block cross-origin (same-site or cross-site)
	// framing requests unless the route is explicitly opted in.
	if !disableFraming && isFramingDest(dest) {
		allowed := false
		if allowFraming != nil {
			if _, pattern := allowFraming.Handler(r); pattern != "" {
				allowed = true
			}
		}
		if !allowed {
			return fmt.Errorf("%w (Sec-Fetch-Site=%q, Sec-Fetch-Dest=%q)", ErrFramingIsolation, site, dest)
		}
	}

	// Resource Isolation Policy: allow same-site requests.
	if site == "same-site" {
		return nil
	}

	// Allow simple top-level cross-site navigations (GET/HEAD navigate to a
	// non-framing destination such as "document").
	if mode == "navigate" && (r.Method == MethodGet || r.Method == MethodHead) && !isFramingDest(dest) {
		return nil
	}

	return fmt.Errorf("%w (Sec-Fetch-Site=%q, Sec-Fetch-Mode=%q, Sec-Fetch-Dest=%q)", ErrResourceIsolation, site, mode, dest)
}

// Handler wraps h with Fetch Metadata Resource and Framing Isolation checks.
func (ri *ResourceIsolation) Handler(h Handler) Handler {
	return HandlerFunc(func(w ResponseWriter, r *Request) {
		if err := ri.Check(r); err != nil {
			ri.mu.RLock()
			reportOnly := ri.reportOnly
			onViolation := ri.onViolation
			ri.mu.RUnlock()
			if onViolation != nil {
				onViolation(r, err)
			}
			if !reportOnly {
				Error(w, err.Error(), StatusForbidden)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

// HostValidation is an HTTP middleware that validates incoming Host headers
// against an explicit allowlist of compile-time constant hostnames (and
// optional subdomain suffixes) to defend against hostname rerouting, DNS
// rebinding, and Host-header injection.
type HostValidation struct {
	mu              sync.RWMutex
	exactHostPorts  map[string]bool // entries configured with explicit port (lowercased)
	exactHosts      map[string]bool // entries configured without port (lowercased)
	subdomainSuffix []string        // e.g. ".example.com" (lowercased)
}

// NewHostValidation constructs a HostValidation middleware allowing only the
// given compile-time constant hostnames (or host:port pairs).
func NewHostValidation(allowedHosts ...stringConstant) *HostValidation {
	hv := &HostValidation{}
	for _, h := range allowedHosts {
		hv.AddAllowedHost(h)
	}
	return hv
}

// AddAllowedHost adds a compile-time constant hostname or host:port to the allowlist.
func (hv *HostValidation) AddAllowedHost(host stringConstant) {
	raw := strings.ToLower(strings.TrimSpace(string(host)))
	if raw == "" {
		return
	}
	hv.mu.Lock()
	defer hv.mu.Unlock()
	if hv.exactHostPorts == nil {
		hv.exactHostPorts = map[string]bool{}
	}
	if hv.exactHosts == nil {
		hv.exactHosts = map[string]bool{}
	}
	if h, p, ok := splitCanonicalHostPort(raw); ok {
		if p != "" {
			hv.exactHostPorts[net.JoinHostPort(h, p)] = true
		} else {
			hv.exactHosts[h] = true
		}
	}
}

// AddAllowedSubdomainSuffix explicitly permits subdomains ending with suffix
// (which must begin with "." and contain at least one label, e.g. ".example.com").
func (hv *HostValidation) AddAllowedSubdomainSuffix(suffix stringConstant) error {
	s := strings.ToLower(strings.TrimSpace(string(suffix)))
	if !strings.HasPrefix(s, ".") || len(s) < 3 || strings.ContainsAny(s, " \t\r\n/@?#\\:") || strings.HasPrefix(s, "..") || strings.HasSuffix(s, ".") {
		return fmt.Errorf("garden/net/http: invalid subdomain suffix %q", s)
	}
	hv.mu.Lock()
	defer hv.mu.Unlock()
	hv.subdomainSuffix = append(hv.subdomainSuffix, s)
	return nil
}

func splitCanonicalHostPort(raw string) (host, port string, ok bool) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n/@?#\\") {
		return "", "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", "", false
		}
	}
	if strings.HasPrefix(raw, "[") {
		// IPv6 literal, with or without port.
		if strings.HasSuffix(raw, "]") {
			inner := raw[1 : len(raw)-1]
			if net.ParseIP(inner) == nil {
				return "", "", false
			}
			return strings.ToLower(inner), "", true
		}
		h, p, err := net.SplitHostPort(raw)
		if err != nil || net.ParseIP(h) == nil || !isValidPort(p) {
			return "", "", false
		}
		return strings.ToLower(h), p, true
	}
	if strings.Count(raw, ":") == 1 {
		h, p, err := net.SplitHostPort(raw)
		if err != nil || h == "" || !isValidPort(p) {
			return "", "", false
		}
		return strings.ToLower(h), p, true
	}
	if strings.Contains(raw, ":") {
		// Unbracketed IPv6 literal (no port).
		if net.ParseIP(raw) == nil {
			return "", "", false
		}
		return strings.ToLower(raw), "", true
	}
	return strings.ToLower(raw), "", true
}

func isValidPort(p string) bool {
	if p == "" {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// Check validates r.Host against the configured hostname allowlist.
func (hv *HostValidation) Check(r *Request) error {
	// Reject duplicate Host headers.
	if hostHdrs := r.Header["Host"]; len(hostHdrs) > 1 {
		return fmt.Errorf("%w: duplicate Host header", ErrMalformedHost)
	} else if len(hostHdrs) == 1 && r.Host != "" && !strings.EqualFold(strings.TrimSpace(hostHdrs[0]), strings.TrimSpace(r.Host)) {
		return fmt.Errorf("%w: conflicting Host header", ErrMalformedHost)
	}

	rawHost := r.Host
	if rawHost == "" {
		if r.ProtoMajor > 1 || (r.ProtoMajor == 1 && r.ProtoMinor >= 1) {
			return fmt.Errorf("%w: empty Host on HTTP/%d.%d", ErrMalformedHost, r.ProtoMajor, r.ProtoMinor)
		}
		return fmt.Errorf("%w: empty Host", ErrMalformedHost)
	}

	host, port, ok := splitCanonicalHostPort(rawHost)
	if !ok || host == "" {
		return fmt.Errorf("%w: %q", ErrMalformedHost, rawHost)
	}

	hv.mu.RLock()
	defer hv.mu.RUnlock()

	if port != "" && hv.exactHostPorts[net.JoinHostPort(host, port)] {
		return nil
	}
	if hv.exactHosts[host] {
		return nil
	}
	for _, suf := range hv.subdomainSuffix {
		if len(host) > len(suf) && strings.HasSuffix(host, suf) {
			return nil
		}
	}
	return fmt.Errorf("%w: %q", ErrInvalidHost, rawHost)
}

// Handler wraps h with Hostname Validation, rejecting malformed hosts with
// 400 Bad Request and unlisted hosts with 421 Misdirected Request.
func (hv *HostValidation) Handler(h Handler) Handler {
	return HandlerFunc(func(w ResponseWriter, r *Request) {
		if err := hv.Check(r); err != nil {
			code := stdhttp.StatusMisdirectedRequest
			if errors.Is(err, ErrMalformedHost) {
				code = StatusBadRequest
			}
			Error(w, err.Error(), code)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// SetOriginScopedCookie sets a cookie enforcing Origin-Scoped Cookie (OSID)
// invariants:
//   - Name must begin with the "__Host-" prefix.
//   - Domain must be empty (prevents sibling-subdomain sharing/planting).
//   - Path must be "/" (required by the __Host- cookie prefix spec).
//   - Secure and HttpOnly are unconditionally enforced.
//   - SameSite defaults to SameSiteLaxMode if unset.
func SetOriginScopedCookie(w ResponseWriter, c *Cookie) error {
	if c == nil {
		return fmt.Errorf("%w: nil cookie", ErrInvalidOriginScopedCookie)
	}
	if !strings.HasPrefix(c.Name, "__Host-") || len(c.Name) == len("__Host-") {
		return fmt.Errorf("%w: cookie name %q must start with \"__Host-\"", ErrInvalidOriginScopedCookie, c.Name)
	}
	if c.Domain != "" {
		return fmt.Errorf("%w: Domain must be empty, got %q", ErrInvalidOriginScopedCookie, c.Domain)
	}
	if c.Path != "/" {
		return fmt.Errorf("%w: Path must be \"/\", got %q", ErrInvalidOriginScopedCookie, c.Path)
	}
	clone := *c
	clone.Secure = !unsafeDisableSecureCookies.Load()
	clone.HttpOnly = true
	if clone.SameSite == 0 || clone.SameSite == SameSiteDefaultMode {
		clone.SameSite = SameSiteLaxMode
	}
	stdhttp.SetCookie(w, &clone)
	return nil
}
