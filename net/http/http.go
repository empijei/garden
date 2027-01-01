// Package http provides a hardened replacement for net/http.
//
// It preserves standard http.Handler and http.ResponseWriter interfaces for
// ergonomic adoption, pairs them with safe typed response helpers (enforced by
// gardenlint banning raw ResponseWriter writes), provides a SecurityHeaders
// middleware modeled on http.CrossOriginProtection with Report-Only support,
// and removes global mutable state (DefaultServeMux, DefaultClient).
package http

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	stdhttp "net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/empijei/garden/html/template"
	gardennet "github.com/empijei/garden/net"
	"github.com/empijei/garden/net/url"
	gardenos "github.com/empijei/garden/os"
)

type stringConstant string

// Safe stdlib interface and type aliases. Global singletons (DefaultServeMux,
// DefaultClient, DefaultTransport) and package-level Handle/Get/Post/
// ListenAndServe/ServeFile/Dir are intentionally omitted.
type (
	Handler               = stdhttp.Handler
	HandlerFunc           = stdhttp.HandlerFunc
	ResponseWriter        = stdhttp.ResponseWriter
	Request               = stdhttp.Request
	Response              = stdhttp.Response
	Header                = stdhttp.Header
	Cookie                = stdhttp.Cookie
	SameSite              = stdhttp.SameSite
	ServeMux              = stdhttp.ServeMux
	RoundTripper          = stdhttp.RoundTripper
	ResponseController    = stdhttp.ResponseController
	CrossOriginProtection = stdhttp.CrossOriginProtection
	Flusher               = stdhttp.Flusher
	Hijacker              = stdhttp.Hijacker
	Transport             = stdhttp.Transport
)

const (
	SameSiteDefaultMode = stdhttp.SameSiteDefaultMode
	SameSiteLaxMode     = stdhttp.SameSiteLaxMode
	SameSiteStrictMode  = stdhttp.SameSiteStrictMode
	SameSiteNoneMode    = stdhttp.SameSiteNoneMode

	MethodGet     = stdhttp.MethodGet
	MethodHead    = stdhttp.MethodHead
	MethodPost    = stdhttp.MethodPost
	MethodPut     = stdhttp.MethodPut
	MethodPatch   = stdhttp.MethodPatch
	MethodDelete  = stdhttp.MethodDelete
	MethodConnect = stdhttp.MethodConnect
	MethodOptions = stdhttp.MethodOptions
	MethodTrace   = stdhttp.MethodTrace

	StatusOK                   = stdhttp.StatusOK
	StatusCreated              = stdhttp.StatusCreated
	StatusAccepted             = stdhttp.StatusAccepted
	StatusNoContent            = stdhttp.StatusNoContent
	StatusMovedPermanently     = stdhttp.StatusMovedPermanently
	StatusFound                = stdhttp.StatusFound
	StatusSeeOther             = stdhttp.StatusSeeOther
	StatusNotModified          = stdhttp.StatusNotModified
	StatusTemporaryRedirect    = stdhttp.StatusTemporaryRedirect
	StatusPermanentRedirect    = stdhttp.StatusPermanentRedirect
	StatusBadRequest           = stdhttp.StatusBadRequest
	StatusUnauthorized         = stdhttp.StatusUnauthorized
	StatusForbidden            = stdhttp.StatusForbidden
	StatusNotFound             = stdhttp.StatusNotFound
	StatusMethodNotAllowed     = stdhttp.StatusMethodNotAllowed
	StatusRequestEntityTooLarge = stdhttp.StatusRequestEntityTooLarge
	StatusUnsupportedMediaType = stdhttp.StatusUnsupportedMediaType
	StatusTooManyRequests      = stdhttp.StatusTooManyRequests
	StatusInternalServerError  = stdhttp.StatusInternalServerError
	StatusBadGateway           = stdhttp.StatusBadGateway
	StatusServiceUnavailable   = stdhttp.StatusServiceUnavailable
)

var (
	NewServeMux              = stdhttp.NewServeMux
	NewCrossOriginProtection = stdhttp.NewCrossOriginProtection
	NewResponseController    = stdhttp.NewResponseController
	MaxBytesReader           = stdhttp.MaxBytesReader
	MaxBytesHandler          = stdhttp.MaxBytesHandler
	TimeoutHandler           = stdhttp.TimeoutHandler
	StripPrefix              = stdhttp.StripPrefix
	StatusText               = stdhttp.StatusText
	ParseTime                = stdhttp.ParseTime
	ErrServerClosed          = stdhttp.ErrServerClosed
	ErrNoCookie              = stdhttp.ErrNoCookie
)

// Safe response write helpers. gardenlint bans direct w.Write / io.WriteString
// / fmt.Fprint* / io.Copy calls on http.ResponseWriter outside this package.

// WriteHTML writes a TrustedHTML body with Content-Type: text/html; charset=utf-8
// and X-Content-Type-Options: nosniff.
func WriteHTML(w ResponseWriter, status int, body template.TrustedHTML) error {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, err := io.WriteString(w, body.String())
	return err
}

// WriteTemplate renders tmpl with data into a buffered TrustedHTML value before
// writing any headers or body bytes, ensuring render errors never leak partial
// output, then writes the result with WriteHTML.
func WriteTemplate(w ResponseWriter, status int, tmpl *template.Template, data any) error {
	if tmpl == nil {
		return template.ErrNilTemplate
	}
	html, err := tmpl.Render(data)
	if err != nil {
		return err
	}
	return WriteHTML(w, status, html)
}

// WriteNamedTemplate renders the named associated template in tmpl with data
// into a buffered TrustedHTML value, then writes the result with WriteHTML.
func WriteNamedTemplate(w ResponseWriter, status int, tmpl *template.Template, name string, data any) error {
	if tmpl == nil {
		return template.ErrNilTemplate
	}
	html, err := tmpl.RenderTemplate(name, data)
	if err != nil {
		return err
	}
	return WriteHTML(w, status, html)
}

// WriteJSON marshals v before sending headers and writes it with
// Content-Type: application/json; charset=utf-8 and X-Content-Type-Options: nosniff.
func WriteJSON(w ResponseWriter, status int, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, err = w.Write(data)
	return err
}

// WriteText writes plain text with Content-Type: text/plain; charset=utf-8
// and X-Content-Type-Options: nosniff.
func WriteText(w ResponseWriter, status int, text string) error {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, err := io.WriteString(w, text)
	return err
}

// WriteNoContent writes a status-only response (e.g. 204 No Content).
func WriteNoContent(w ResponseWriter, status int) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
}

// ErrDisallowedMediaType is returned by ServeSafeFile and ServeSafeFileFromRoot
// when a file's extension or sniffed contents are not on the safe media allowlist.
var ErrDisallowedMediaType = errors.New("garden/net/http: disallowed media type")

// safeMediaTypes is an explicit allowlist of non-scriptable media types.
// Active/markup formats such as text/html, application/xhtml+xml, image/svg+xml,
// JavaScript, CSS, XML, and PDF are intentionally excluded.
var safeMediaTypes = map[string]bool{
	// Raster images (image/svg+xml intentionally excluded).
	"image/png":                true,
	"image/jpeg":               true,
	"image/gif":                true,
	"image/webp":               true,
	"image/avif":               true,
	"image/bmp":                true,
	"image/x-icon":             true,
	"image/vnd.microsoft.icon": true,
	// Audio.
	"audio/mpeg":  true,
	"audio/mp4":   true,
	"audio/ogg":   true,
	"audio/wav":   true,
	"audio/wave":  true,
	"audio/x-wav": true,
	"audio/webm":  true,
	"audio/flac":  true,
	"audio/aac":   true,
	// Video.
	"video/mp4":  true,
	"video/webm": true,
	"video/ogg":  true,
	// Fonts.
	"font/woff":  true,
	"font/woff2": true,
	"font/ttf":   true,
	"font/otf":   true,
}

var activeMarkupTypes = map[string]bool{
	"text/html":             true,
	"text/xml":              true,
	"application/xml":       true,
	"application/xhtml+xml": true,
	"image/svg+xml":         true,
}

// IsSafeMediaType reports whether mediaType is on the explicit non-scriptable
// media allowlist used by ServeSafeFile and ServeSafeFileFromRoot.
func IsSafeMediaType(mediaType string) bool {
	mt, _, err := mime.ParseMediaType(mediaType)
	if err != nil {
		return false
	}
	return safeMediaTypes[strings.ToLower(mt)]
}

// ServeSafeFile serves a file at a compile-time TrustedPath only if both its
// extension (when known) and sniffed content match the non-scriptable media
// allowlist (raster images, audio, video, fonts). Dangerous or active content
// such as HTML, SVG, JavaScript, CSS, XML, and polyglot files disguised under
// safe extensions are rejected with ErrDisallowedMediaType before any response
// headers or bytes are written.
func ServeSafeFile(w ResponseWriter, r *Request, path gardenos.TrustedPath) error {
	f, err := gardenos.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return serveSafeFile(w, r, f)
}

// ServeSafeFileFromRoot opens relPath strictly confined inside root and serves
// it only if it passes the same safe media type checks as ServeSafeFile.
func ServeSafeFileFromRoot(w ResponseWriter, r *Request, root *gardenos.Root, relPath string) error {
	if root == nil {
		return errors.New("garden/net/http: nil os.Root")
	}
	f, err := root.Open(relPath)
	if err != nil {
		return err
	}
	defer f.Close()
	return serveSafeFile(w, r, f)
}

func hasActiveMarkupPrefix(sample []byte) bool {
	trimmed := bytes.ToLower(bytes.TrimLeft(sample, " \t\r\n\xef\xbb\xbf"))
	return bytes.HasPrefix(trimmed, []byte("<!doctype")) ||
		bytes.HasPrefix(trimmed, []byte("<html")) ||
		bytes.HasPrefix(trimmed, []byte("<svg")) ||
		bytes.HasPrefix(trimmed, []byte("<script"))
}

func serveSafeFile(w ResponseWriter, r *Request, f *gardenos.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%w: path is a directory", ErrDisallowedMediaType)
	}

	var buf [512]byte
	n, err := io.ReadFull(f, buf[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	sample := buf[:n]

	sniffed, _, _ := mime.ParseMediaType(stdhttp.DetectContentType(sample))
	sniffed = strings.ToLower(sniffed)
	if activeMarkupTypes[sniffed] || hasActiveMarkupPrefix(sample) {
		return fmt.Errorf("%w: detected active/markup content (%s)", ErrDisallowedMediaType, sniffed)
	}

	var extType string
	if ext := filepath.Ext(info.Name()); ext != "" {
		if mt, _, err := mime.ParseMediaType(mime.TypeByExtension(ext)); err == nil {
			extType = strings.ToLower(mt)
		}
	}

	contentType := extType
	if contentType == "" {
		contentType = sniffed
	}
	if !safeMediaTypes[contentType] {
		return fmt.Errorf("%w: %q is not an allowed media type", ErrDisallowedMediaType, contentType)
	}
	// Reject mismatched non-generic sniffed content (e.g., PDF/ZIP renamed to .png).
	if extType != "" && sniffed != "application/octet-stream" && sniffed != "text/plain" && sniffed != extType {
		if !safeMediaTypes[sniffed] && sniffed != "application/ogg" {
			return fmt.Errorf("%w: extension %q does not match sniffed content %q", ErrDisallowedMediaType, extType, sniffed)
		}
	}

	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	stdhttp.ServeContent(w, r, info.Name(), info.ModTime(), f)
	return nil
}

// Error writes a plain-text error response with X-Content-Type-Options: nosniff.
func Error(w ResponseWriter, msg string, code int) {
	stdhttp.Error(w, msg, code)
}

// Redirect issues an HTTP redirect to a validated TrustedURL.
func Redirect(w ResponseWriter, r *Request, target url.TrustedURL, code int) {
	stdhttp.Redirect(w, r, target.String(), code)
}

// SetSecureCookie sets a cookie enforcing Secure and HttpOnly attributes and
// defaulting SameSite to Lax.
func SetSecureCookie(w ResponseWriter, c *Cookie) error {
	if c == nil {
		return errors.New("garden/net/http: nil cookie")
	}
	if c.Name == "" {
		return errors.New("garden/net/http: empty cookie name")
	}
	clone := *c
	clone.Secure = true
	clone.HttpOnly = true
	if clone.SameSite == 0 || clone.SameSite == SameSiteDefaultMode {
		clone.SameSite = SameSiteLaxMode
	}
	stdhttp.SetCookie(w, &clone)
	return nil
}

// FileServerFS returns a handler that serves files from fsys with
// X-Content-Type-Options: nosniff and directory listing disabled.
func FileServerFS(fsys fs.FS) Handler {
	base := stdhttp.FileServerFS(noListFS{fsys})
	return HandlerFunc(func(w ResponseWriter, r *Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		base.ServeHTTP(w, r)
	})
}

// FileServerRoot returns a handler serving files strictly confined inside root.
func FileServerRoot(root *gardenos.Root) Handler {
	if root == nil {
		panic("garden/net/http: nil os.Root")
	}
	return FileServerFS(root.FS())
}

type noListFS struct{ fsys fs.FS }

func (n noListFS) Open(name string) (fs.File, error) {
	f, err := n.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if st.IsDir() {
		indexName := "index.html"
		if name != "." && name != "" {
			indexName = strings.TrimSuffix(name, "/") + "/index.html"
		}
		if _, err := fs.Stat(n.fsys, indexName); err != nil {
			_ = f.Close()
			return nil, fs.ErrNotExist
		}
	}
	return f, nil
}

// Default web.dev/security recommended header values.
const (
	DefaultCSP               = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; upgrade-insecure-requests"
	DefaultCOOP              = "same-origin"
	DefaultCOEP              = "require-corp"
	DefaultCORP              = "same-origin"
	DefaultHSTS              = "max-age=63072000; includeSubDomains"
	DefaultFrameOptions      = "DENY"
	DefaultReferrerPolicy    = "strict-origin-when-cross-origin"
	DefaultPermissionsPolicy = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
)

// SecurityHeaders is an HTTP middleware modeled on http.CrossOriginProtection
// that sets all web.dev/security recommended response headers by default.
//
// The zero value of SecurityHeaders is valid and applies all default headers
// in enforcement mode with no bypass patterns.
type SecurityHeaders struct {
	mu                sync.RWMutex
	csp               string
	coop              string
	coep              string
	corp              string
	hsts              string
	frameOptions      string
	referrerPolicy    string
	permissionsPolicy string
	reportOnly        bool
	reportGroup       string
	reportEndpoint    string
	bypass            *ServeMux
}

// NewSecurityHeaders returns a SecurityHeaders middleware initialized with
// strict web.dev/security defaults.
func NewSecurityHeaders() *SecurityHeaders {
	return &SecurityHeaders{}
}

func (s *SecurityHeaders) SetCSP(v stringConstant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.csp = string(v)
}

func (s *SecurityHeaders) SetCOOP(v stringConstant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.coop = string(v)
}

func (s *SecurityHeaders) SetCOEP(v stringConstant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.coep = string(v)
}

func (s *SecurityHeaders) SetCORP(v stringConstant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.corp = string(v)
}

func (s *SecurityHeaders) SetHSTS(v stringConstant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hsts = string(v)
}

func (s *SecurityHeaders) SetFrameOptions(v stringConstant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.frameOptions = string(v)
}

func (s *SecurityHeaders) SetReferrerPolicy(v stringConstant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.referrerPolicy = string(v)
}

func (s *SecurityHeaders) SetPermissionsPolicy(v stringConstant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.permissionsPolicy = string(v)
}

// SetReportOnly toggles Report-Only mode for CSP, COOP, and COEP headers so
// policies can be rolled out and validated against a reporting collector before
// flipping to enforcement.
func (s *SecurityHeaders) SetReportOnly(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reportOnly = enabled
}

// SetReportingEndpoint configures the Reporting-Endpoints header and attaches
// report-to/report-uri directives to CSP and report-to to COOP/COEP.
func (s *SecurityHeaders) SetReportingEndpoint(name stringConstant, endpoint url.TrustedURL) error {
	group := strings.TrimSpace(string(name))
	if group == "" || strings.ContainsAny(group, " \t\r\n=;,\"") {
		return fmt.Errorf("garden/net/http: invalid reporting group name %q", group)
	}
	ep := endpoint.String()
	if ep == "" || strings.ContainsAny(ep, "\r\n\"") {
		return errors.New("garden/net/http: invalid reporting endpoint URL")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reportGroup = group
	s.reportEndpoint = ep
	return nil
}

// AddInsecureBypassPattern exempts requests matching a ServeMux pattern from
// SecurityHeaders (mirroring http.CrossOriginProtection.AddInsecureBypassPattern).
func (s *SecurityHeaders) AddInsecureBypassPattern(pattern string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bypass == nil {
		s.bypass = NewServeMux()
	}
	s.bypass.HandleFunc(pattern, func(ResponseWriter, *Request) {})
}

func effective(override, def string) string {
	if override != "" {
		return override
	}
	return def
}

// Apply sets the configured security headers on w.
func (s *SecurityHeaders) Apply(w ResponseWriter) {
	s.mu.RLock()
	csp := effective(s.csp, DefaultCSP)
	coop := effective(s.coop, DefaultCOOP)
	coep := effective(s.coep, DefaultCOEP)
	corp := effective(s.corp, DefaultCORP)
	hsts := effective(s.hsts, DefaultHSTS)
	frame := effective(s.frameOptions, DefaultFrameOptions)
	referrer := effective(s.referrerPolicy, DefaultReferrerPolicy)
	perms := effective(s.permissionsPolicy, DefaultPermissionsPolicy)
	reportOnly := s.reportOnly
	group := s.reportGroup
	endpoint := s.reportEndpoint
	s.mu.RUnlock()

	h := w.Header()
	if group != "" && endpoint != "" {
		h.Set("Reporting-Endpoints", fmt.Sprintf(`%s="%s"`, group, endpoint))
		if !strings.Contains(csp, "report-to") {
			csp += "; report-to " + group
		}
		if !strings.Contains(csp, "report-uri") {
			csp += "; report-uri " + endpoint
		}
		if !strings.Contains(coop, "report-to") {
			coop += fmt.Sprintf(`; report-to="%s"`, group)
		}
		if !strings.Contains(coep, "report-to") {
			coep += fmt.Sprintf(`; report-to="%s"`, group)
		}
	}

	if reportOnly {
		h.Set("Content-Security-Policy-Report-Only", csp)
		h.Set("Cross-Origin-Opener-Policy-Report-Only", coop)
		h.Set("Cross-Origin-Embedder-Policy-Report-Only", coep)
	} else {
		h.Set("Content-Security-Policy", csp)
		h.Set("Cross-Origin-Opener-Policy", coop)
		h.Set("Cross-Origin-Embedder-Policy", coep)
	}

	h.Set("Cross-Origin-Resource-Policy", corp)
	h.Set("Strict-Transport-Security", hsts)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", frame)
	h.Set("Referrer-Policy", referrer)
	h.Set("Permissions-Policy", perms)
}

// Handler wraps h with SecurityHeaders unless the request matches a bypass pattern.
func (s *SecurityHeaders) Handler(h Handler) Handler {
	return HandlerFunc(func(w ResponseWriter, r *Request) {
		s.mu.RLock()
		bypass := s.bypass
		s.mu.RUnlock()
		if bypass != nil {
			if _, pattern := bypass.Handler(r); pattern != "" {
				h.ServeHTTP(w, r)
				return
			}
		}
		s.Apply(w)
		h.ServeHTTP(w, r)
	})
}

// ProtectHandler wraps h with both default SecurityHeaders and
// http.CrossOriginProtection (Fetch Metadata CSRF defense).
func ProtectHandler(h Handler) Handler {
	return NewCrossOriginProtection().Handler(NewSecurityHeaders().Handler(h))
}

// Default server limits and timeouts.
const (
	DefaultReadHeaderTimeout = 5 * time.Second
	DefaultReadTimeout       = 15 * time.Second
	DefaultWriteTimeout      = 30 * time.Second
	DefaultIdleTimeout       = 60 * time.Second
	DefaultMaxHeaderBytes    = 64 << 10
)

// Server wraps *net/http.Server with mandatory timeouts, header caps, TLS >= 1.2
// (default 1.3), and default ProtectHandler wrapping.
type Server struct {
	inner *stdhttp.Server
}

// NewServer constructs a hardened Server bound to addr. handler is wrapped with
// ProtectHandler (SecurityHeaders + CrossOriginProtection) automatically.
func NewServer(addr string, handler Handler) *Server {
	if handler == nil {
		panic("garden/net/http: nil handler")
	}
	return &Server{
		inner: &stdhttp.Server{
			Addr:              addr,
			Handler:           ProtectHandler(handler),
			ReadHeaderTimeout: DefaultReadHeaderTimeout,
			ReadTimeout:       DefaultReadTimeout,
			WriteTimeout:      DefaultWriteTimeout,
			IdleTimeout:       DefaultIdleTimeout,
			MaxHeaderBytes:    DefaultMaxHeaderBytes,
			TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
			},
		},
	}
}

func (s *Server) SetReadHeaderTimeout(d time.Duration) error {
	if d <= 0 {
		return errors.New("garden/net/http: ReadHeaderTimeout must be positive")
	}
	s.inner.ReadHeaderTimeout = d
	return nil
}

func (s *Server) SetReadTimeout(d time.Duration) error {
	if d <= 0 {
		return errors.New("garden/net/http: ReadTimeout must be positive")
	}
	s.inner.ReadTimeout = d
	return nil
}

func (s *Server) SetWriteTimeout(d time.Duration) error {
	if d <= 0 {
		return errors.New("garden/net/http: WriteTimeout must be positive")
	}
	s.inner.WriteTimeout = d
	return nil
}

func (s *Server) SetIdleTimeout(d time.Duration) error {
	if d <= 0 {
		return errors.New("garden/net/http: IdleTimeout must be positive")
	}
	s.inner.IdleTimeout = d
	return nil
}

func (s *Server) SetMaxHeaderBytes(n int) error {
	if n <= 0 {
		return errors.New("garden/net/http: MaxHeaderBytes must be positive")
	}
	s.inner.MaxHeaderBytes = n
	return nil
}

// SetTLSConfig applies cfg after enforcing MinVersion >= TLS 1.2 and disallowing
// InsecureSkipVerify.
func (s *Server) SetTLSConfig(cfg *tls.Config) error {
	if cfg == nil {
		return errors.New("garden/net/http: nil TLS config")
	}
	if cfg.InsecureSkipVerify {
		return errors.New("garden/net/http: InsecureSkipVerify is forbidden")
	}
	clone := cfg.Clone()
	if clone.MinVersion < tls.VersionTLS12 {
		clone.MinVersion = tls.VersionTLS12
	}
	s.inner.TLSConfig = clone
	return nil
}

// SetRawHandler replaces the server handler (e.g. when supplying custom
// SecurityHeaders or CrossOriginProtection configuration).
func (s *Server) SetRawHandler(h Handler) {
	if h == nil {
		panic("garden/net/http: nil handler")
	}
	s.inner.Handler = h
}

func (s *Server) ListenAndServe() error { return s.inner.ListenAndServe() }
func (s *Server) ListenAndServeTLS(certFile, keyFile gardenos.TrustedPath) error {
	return s.inner.ListenAndServeTLS(certFile.String(), keyFile.String())
}
func (s *Server) Serve(l gardennet.Listener) error    { return s.inner.Serve(l) }
func (s *Server) Shutdown(ctx context.Context) error  { return s.inner.Shutdown(ctx) }
func (s *Server) Close() error                        { return s.inner.Close() }

// DefaultClientTimeout is applied to every Client created by NewClient.
const DefaultClientTimeout = 30 * time.Second

// Client wraps *net/http.Client with mandatory timeouts, an SSRF-blocking
// SafeDialer transport, TLS >= 1.2, redirect caps, HTTPS->HTTP downgrade
// rejection, and cross-origin sensitive header stripping.
type Client struct {
	inner  *stdhttp.Client
	dialer *gardennet.SafeDialer
}

// NewClient constructs a hardened HTTP client.
func NewClient() *Client {
	dialer := gardennet.NewDialer()
	tr := &stdhttp.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
	c := &stdhttp.Client{
		Transport: tr,
		Timeout:   DefaultClientTimeout,
		CheckRedirect: func(req *Request, via []*Request) error {
			if len(via) >= 10 {
				return errors.New("garden/net/http: stopped after 10 redirects")
			}
			prev := via[len(via)-1]
			if strings.EqualFold(prev.URL.Scheme, "https") && strings.EqualFold(req.URL.Scheme, "http") {
				return errors.New("garden/net/http: refusing HTTPS to HTTP redirect downgrade")
			}
			if !strings.EqualFold(req.URL.Scheme, "http") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("garden/net/http: refusing redirect to scheme %q", req.URL.Scheme)
			}
			if !strings.EqualFold(prev.URL.Host, req.URL.Host) {
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
			}
			return nil
		},
	}
	return &Client{inner: c, dialer: dialer}
}

// AllowPrefixes explicitly permits the client's SafeDialer to connect to the
// given IP prefixes (useful for internal services or local test servers).
func (c *Client) AllowPrefixes(prefixes ...netip.Prefix) {
	c.dialer.AllowPrefixes(prefixes...)
}

// SetTimeout configures the client timeout; non-positive values are rejected.
func (c *Client) SetTimeout(d time.Duration) error {
	if d <= 0 {
		return errors.New("garden/net/http: client timeout must be positive")
	}
	c.inner.Timeout = d
	return nil
}

// Transport returns the hardened RoundTripper backing c (for ReverseProxy reuse).
func (c *Client) Transport() RoundTripper {
	return c.inner.Transport
}

// Do sends req and returns the response.
func (c *Client) Do(req *Request) (*Response, error) {
	return c.inner.Do(req)
}

// NewRequestWithContext constructs a request targeting a validated TrustedURL.
// Context-free NewRequest is intentionally omitted.
func NewRequestWithContext(ctx context.Context, method string, target url.TrustedURL, body io.Reader) (*Request, error) {
	if ctx == nil {
		return nil, errors.New("garden/net/http: nil context")
	}
	return stdhttp.NewRequestWithContext(ctx, method, target.String(), body)
}
