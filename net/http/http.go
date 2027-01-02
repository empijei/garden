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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	stdhttp "net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gardenrand "github.com/empijei/garden/crypto/rand"
	gardentls "github.com/empijei/garden/crypto/tls"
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
	CookieJar             = stdhttp.CookieJar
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

	StatusContinue                      = stdhttp.StatusContinue
	StatusSwitchingProtocols            = stdhttp.StatusSwitchingProtocols
	StatusProcessing                    = stdhttp.StatusProcessing
	StatusEarlyHints                    = stdhttp.StatusEarlyHints
	StatusOK                            = stdhttp.StatusOK
	StatusCreated                       = stdhttp.StatusCreated
	StatusAccepted                      = stdhttp.StatusAccepted
	StatusNonAuthoritativeInfo          = stdhttp.StatusNonAuthoritativeInfo
	StatusNoContent                     = stdhttp.StatusNoContent
	StatusResetContent                  = stdhttp.StatusResetContent
	StatusPartialContent                = stdhttp.StatusPartialContent
	StatusMultiStatus                   = stdhttp.StatusMultiStatus
	StatusAlreadyReported               = stdhttp.StatusAlreadyReported
	StatusIMUsed                        = stdhttp.StatusIMUsed
	StatusMultipleChoices               = stdhttp.StatusMultipleChoices
	StatusMovedPermanently              = stdhttp.StatusMovedPermanently
	StatusFound                         = stdhttp.StatusFound
	StatusSeeOther                      = stdhttp.StatusSeeOther
	StatusNotModified                   = stdhttp.StatusNotModified
	StatusUseProxy                      = stdhttp.StatusUseProxy
	StatusTemporaryRedirect             = stdhttp.StatusTemporaryRedirect
	StatusPermanentRedirect             = stdhttp.StatusPermanentRedirect
	StatusBadRequest                    = stdhttp.StatusBadRequest
	StatusUnauthorized                  = stdhttp.StatusUnauthorized
	StatusPaymentRequired               = stdhttp.StatusPaymentRequired
	StatusForbidden                     = stdhttp.StatusForbidden
	StatusNotFound                      = stdhttp.StatusNotFound
	StatusMethodNotAllowed              = stdhttp.StatusMethodNotAllowed
	StatusNotAcceptable                 = stdhttp.StatusNotAcceptable
	StatusProxyAuthRequired             = stdhttp.StatusProxyAuthRequired
	StatusRequestTimeout                = stdhttp.StatusRequestTimeout
	StatusConflict                      = stdhttp.StatusConflict
	StatusGone                          = stdhttp.StatusGone
	StatusLengthRequired                = stdhttp.StatusLengthRequired
	StatusPreconditionFailed            = stdhttp.StatusPreconditionFailed
	StatusRequestEntityTooLarge         = stdhttp.StatusRequestEntityTooLarge
	StatusRequestURITooLong             = stdhttp.StatusRequestURITooLong
	StatusUnsupportedMediaType          = stdhttp.StatusUnsupportedMediaType
	StatusRequestedRangeNotSatisfiable  = stdhttp.StatusRequestedRangeNotSatisfiable
	StatusExpectationFailed             = stdhttp.StatusExpectationFailed
	StatusTeapot                        = stdhttp.StatusTeapot
	StatusMisdirectedRequest            = stdhttp.StatusMisdirectedRequest
	StatusUnprocessableEntity           = stdhttp.StatusUnprocessableEntity
	StatusLocked                        = stdhttp.StatusLocked
	StatusFailedDependency              = stdhttp.StatusFailedDependency
	StatusTooEarly                      = stdhttp.StatusTooEarly
	StatusUpgradeRequired               = stdhttp.StatusUpgradeRequired
	StatusPreconditionRequired          = stdhttp.StatusPreconditionRequired
	StatusTooManyRequests               = stdhttp.StatusTooManyRequests
	StatusRequestHeaderFieldsTooLarge   = stdhttp.StatusRequestHeaderFieldsTooLarge
	StatusUnavailableForLegalReasons    = stdhttp.StatusUnavailableForLegalReasons
	StatusInternalServerError           = stdhttp.StatusInternalServerError
	StatusNotImplemented                = stdhttp.StatusNotImplemented
	StatusBadGateway                    = stdhttp.StatusBadGateway
	StatusServiceUnavailable            = stdhttp.StatusServiceUnavailable
	StatusGatewayTimeout                = stdhttp.StatusGatewayTimeout
	StatusHTTPVersionNotSupported       = stdhttp.StatusHTTPVersionNotSupported
	StatusVariantAlsoNegotiates         = stdhttp.StatusVariantAlsoNegotiates
	StatusInsufficientStorage           = stdhttp.StatusInsufficientStorage
	StatusLoopDetected                  = stdhttp.StatusLoopDetected
	StatusNotExtended                   = stdhttp.StatusNotExtended
	StatusNetworkAuthenticationRequired = stdhttp.StatusNetworkAuthenticationRequired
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
	CanonicalHeaderKey       = stdhttp.CanonicalHeaderKey
	DetectContentType        = stdhttp.DetectContentType
	ParseHTTPVersion         = stdhttp.ParseHTTPVersion
	ReadRequest              = stdhttp.ReadRequest
	ReadResponse             = stdhttp.ReadResponse
	NotFound                 = stdhttp.NotFound
	NotFoundHandler          = stdhttp.NotFoundHandler
	RedirectHandler          = stdhttp.RedirectHandler
	NoBody                   = stdhttp.NoBody
	ErrServerClosed          = stdhttp.ErrServerClosed
	ErrNoCookie              = stdhttp.ErrNoCookie
	ErrBodyNotAllowed        = stdhttp.ErrBodyNotAllowed
	ErrHandlerTimeout        = stdhttp.ErrHandlerTimeout
	ErrMissingFile           = stdhttp.ErrMissingFile
	ErrUseLastResponse       = stdhttp.ErrUseLastResponse
	ErrAbortHandler          = stdhttp.ErrAbortHandler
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

var disallowedWriteMediaTypes = map[string]bool{
	"text/html":                true,
	"application/xhtml+xml":    true,
	"image/svg+xml":            true,
	"text/javascript":          true,
	"application/javascript":   true,
	"application/x-javascript": true,
	"text/xml":                 true,
	"application/xml":          true,
}

func validateNonActiveContentType(contentType string) (string, error) {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return "", fmt.Errorf("%w: invalid content type %q: %v", ErrDisallowedMediaType, contentType, err)
	}
	mt = strings.ToLower(mt)
	if disallowedWriteMediaTypes[mt] {
		return "", fmt.Errorf("%w: active/scriptable content type %q is disallowed; use WriteHTML/WriteTemplate for HTML", ErrDisallowedMediaType, mt)
	}
	return contentType, nil
}

// WriteBytes writes raw bytes with a compile-time constant non-active
// Content-Type (e.g., protobuf, CSV, Prometheus metrics, binary payloads) and
// X-Content-Type-Options: nosniff.
func WriteBytes(w ResponseWriter, status int, contentType stringConstant, data []byte) error {
	ct, err := validateNonActiveContentType(string(contentType))
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, err = w.Write(data)
	return err
}

// Stream copies r to w with a compile-time constant non-active Content-Type
// (e.g., SSE "text/event-stream", NDJSON, metrics, binary streams) and
// X-Content-Type-Options: nosniff.
func Stream(w ResponseWriter, status int, contentType stringConstant, r io.Reader) (int64, error) {
	if r == nil {
		return 0, errors.New("garden/net/http: nil reader")
	}
	ct, err := validateNonActiveContentType(string(contentType))
	if err != nil {
		return 0, err
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	return io.Copy(w, r)
}

func sanitizeDownloadFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if idx := strings.LastIndexByte(name, '/'); idx >= 0 {
		name = name[idx+1:]
	}
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x20 || c == 0x7f || c == '"' || c == ';' || c == '\\' || c == '/' {
			continue
		}
		b.WriteByte(c)
	}
	out := strings.TrimSpace(b.String())
	if out == "" || out == "." || out == ".." {
		return "download"
	}
	return out
}

// WriteDownload streams r as an attachment with Content-Type: application/octet-stream,
// X-Content-Type-Options: nosniff, and a sanitized Content-Disposition filename.
func WriteDownload(w ResponseWriter, filename string, r io.Reader) (int64, error) {
	if r == nil {
		return 0, errors.New("garden/net/http: nil reader")
	}
	safeName := sanitizeDownloadFilename(filename)
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeName))
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(StatusOK)
	return io.Copy(w, r)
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

func detectSafeMediaType(name string, sample []byte) (string, error) {
	sniffed, _, _ := mime.ParseMediaType(stdhttp.DetectContentType(sample))
	sniffed = strings.ToLower(sniffed)
	if activeMarkupTypes[sniffed] || hasActiveMarkupPrefix(sample) {
		return "", fmt.Errorf("%w: detected active/markup content (%s)", ErrDisallowedMediaType, sniffed)
	}

	var extType string
	if ext := filepath.Ext(name); ext != "" {
		if mt, _, err := mime.ParseMediaType(mime.TypeByExtension(ext)); err == nil {
			extType = strings.ToLower(mt)
		}
	}

	contentType := extType
	if contentType == "" {
		contentType = sniffed
	}
	if !safeMediaTypes[contentType] {
		return "", fmt.Errorf("%w: %q is not an allowed media type", ErrDisallowedMediaType, contentType)
	}
	// Reject mismatched non-generic sniffed content (e.g., PDF/ZIP renamed to .png).
	if extType != "" && sniffed != "application/octet-stream" && sniffed != "text/plain" && sniffed != extType {
		if !safeMediaTypes[sniffed] && sniffed != "application/ogg" {
			return "", fmt.Errorf("%w: extension %q does not match sniffed content %q", ErrDisallowedMediaType, extType, sniffed)
		}
	}
	return contentType, nil
}

// ServeContent wraps net/http.ServeContent, restricting served content to the
// explicit non-scriptable media allowlist (raster images, audio, video, fonts)
// and setting Content-Type and X-Content-Type-Options: nosniff before writing.
func ServeContent(w ResponseWriter, r *Request, name string, modtime time.Time, content io.ReadSeeker) error {
	if content == nil {
		return errors.New("garden/net/http: nil content")
	}
	start, err := content.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	var buf [512]byte
	n, err := io.ReadFull(content, buf[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	if _, err := content.Seek(start, io.SeekStart); err != nil {
		return err
	}
	contentType, err := detectSafeMediaType(name, buf[:n])
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	stdhttp.ServeContent(w, r, name, modtime, content)
	return nil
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

	contentType, err := detectSafeMediaType(info.Name(), buf[:n])
	if err != nil {
		return err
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
// WARNING: If target came from url.ParseHTTPS / url.ParseHTTPOrHTTPS on
// untrusted user input, prefer RedirectSameOrigin or RedirectAllowlistedHost
// to prevent open redirects to arbitrary external origins.
func Redirect(w ResponseWriter, r *Request, target url.TrustedURL, code int) {
	stdhttp.Redirect(w, r, target.String(), code)
}

// RedirectSameOrigin validates rawPath as a strict same-origin relative path
// (rejecting schemes, hosts, "//evil.com", backslashes, and control chars) and
// redirects to it.
func RedirectSameOrigin(w ResponseWriter, r *Request, rawPath string, code int) error {
	target, err := url.SanitizeRelativePath(rawPath)
	if err != nil {
		return err
	}
	stdhttp.Redirect(w, r, target.String(), code)
	return nil
}

// RedirectAllowlistedHost validates rawURL as an https:// URL whose host
// matches one of allowedHosts (case-insensitive) and redirects to it.
func RedirectAllowlistedHost(w ResponseWriter, r *Request, rawURL string, allowedHosts []string, code int) error {
	target, err := url.ParseHTTPS(rawURL)
	if err != nil {
		return err
	}
	// Extract host from validated https:// URL.
	rest := strings.TrimPrefix(target.String(), "https://")
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		rest = rest[:idx]
	}
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		return errors.New("garden/net/http: redirect URL must not contain userinfo")
	}
	for _, h := range allowedHosts {
		if h != "" && strings.EqualFold(rest, h) {
			stdhttp.Redirect(w, r, target.String(), code)
			return nil
		}
	}
	return fmt.Errorf("garden/net/http: redirect host %q is not allowlisted", rest)
}

var unsafeDisableSecureCookies atomic.Bool

// UnsafeDisableSecureCookiesForTesting disables the automatic Secure=true
// enforcement in SetSecureCookie and SetOriginScopedCookie for local HTTP
// testing. It MUST NOT be enabled in production.
func UnsafeDisableSecureCookiesForTesting(disable bool) {
	unsafeDisableSecureCookies.Store(disable)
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
	clone.Secure = !unsafeDisableSecureCookies.Load()
	clone.HttpOnly = true
	if clone.SameSite == 0 || clone.SameSite == SameSiteDefaultMode {
		clone.SameSite = SameSiteLaxMode
	}
	stdhttp.SetCookie(w, &clone)
	return nil
}

// SetCookie sets a cookie.
//
// Deprecated: Use SetSecureCookie or, better, SetOriginScopedCookie instead.
func SetCookie(w ResponseWriter, c *Cookie) error {
	stdhttp.SetCookie(w, c)
	return nil
}

// FileServerFS returns a handler that serves files from fsys with
// X-Content-Type-Options: nosniff and directory listing disabled.
//
// SECURITY: FileServerFS serves all file types (including HTML, SVG, and
// JavaScript) and MUST only be used for trusted static asset bundles. For
// untrusted or user-uploaded files, use ServeSafeFileFromRoot or ServeContent.
func FileServerFS(fsys fs.FS) Handler {
	base := stdhttp.FileServerFS(noListFS{fsys})
	return HandlerFunc(func(w ResponseWriter, r *Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		base.ServeHTTP(w, r)
	})
}

// FileServerRoot returns a handler serving files strictly confined inside root.
//
// SECURITY: FileServerRoot serves all file types (including HTML, SVG, and
// JavaScript) and MUST only be used for trusted static asset bundles. For
// untrusted or user-uploaded files, use ServeSafeFileFromRoot or ServeContent.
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

// Default web.dev/security and Google frontend recommended header values.
const (
	DefaultCSP               = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; require-trusted-types-for 'script'; upgrade-insecure-requests"
	DefaultCOOP              = "same-origin"
	DefaultCOEP              = "require-corp"
	DefaultCORP              = "same-origin"
	DefaultHSTS              = "max-age=63072000; includeSubDomains"
	DefaultFrameOptions      = "DENY"
	DefaultReferrerPolicy    = "strict-origin-when-cross-origin"
	DefaultPermissionsPolicy = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
)

type cspNonceContextKey struct{}

// CSPNonce returns the per-request cryptographic CSP nonce stored in ctx by
// SecurityHeaders.Handler, or "" if none is present.
func CSPNonce(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(cspNonceContextKey{}).(string)
	return v
}

func withCSPNonce(ctx context.Context, nonce string) context.Context {
	return context.WithValue(ctx, cspNonceContextKey{}, nonce)
}

func generateCSPNonce() string {
	b, err := gardenrand.Bytes(16)
	if err != nil {
		panic("garden/net/http: failed to generate CSP nonce: " + err.Error())
	}
	return base64.StdEncoding.EncodeToString(b)
}

func buildDefaultStrictCSP(nonce string) string {
	return fmt.Sprintf(
		"default-src 'none'; script-src 'nonce-%s' 'strict-dynamic'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; require-trusted-types-for 'script'; upgrade-insecure-requests",
		nonce,
	)
}

// SecurityHeaders is an HTTP middleware modeled on http.CrossOriginProtection
// that sets all web.dev/security recommended response headers by default,
// including nonce-based Strict CSP, Trusted Types, and optional dual-header
// allowlist CSP for 3rd-party script blocking.
//
// The zero value of SecurityHeaders is valid and applies all default headers
// in enforcement mode with no bypass patterns.
type SecurityHeaders struct {
	mu                   sync.RWMutex
	csp                  string
	staticCSP            bool
	allowlistCSP         string
	extraCSPs            []string
	trustedTypesPolicies []string
	coop                 string
	coep                 string
	corp                 string
	hsts                 string
	frameOptions         string
	referrerPolicy       string
	permissionsPolicy    string
	disabled             map[string]bool
	reportOnly           bool
	reportGroup          string
	reportEndpoint       string
	bypass               *ServeMux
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

// SetStaticCSP switches the default primary CSP between nonce-based Strict CSP
// (false, the default) and static 'self' allowlist CSP (true).
func (s *SecurityHeaders) SetStaticCSP(enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.staticCSP = enabled
}

// SetAllowlistCSP configures an independent second Content-Security-Policy
// header (e.g., to restrict script sources to first-party origins alongside a
// nonce-based Strict CSP).
func (s *SecurityHeaders) SetAllowlistCSP(v stringConstant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allowlistCSP = string(v)
}

// AddCSPPolicy appends an additional independent Content-Security-Policy header
// emitted alongside the primary CSP.
func (s *SecurityHeaders) AddCSPPolicy(v stringConstant) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if trimmed := strings.TrimSpace(string(v)); trimmed != "" {
		s.extraCSPs = append(s.extraCSPs, trimmed)
	}
}

// SetTrustedTypesPolicies configures the CSP `trusted-types` policy allowlist
// directive (e.g., "default", "my-app-policy", "'allow-duplicates'").
func (s *SecurityHeaders) SetTrustedTypesPolicies(policies ...stringConstant) error {
	validated := make([]string, 0, len(policies))
	for _, p := range policies {
		tok := strings.TrimSpace(string(p))
		if tok == "" || strings.ContainsAny(tok, " \t\r\n;,") {
			return fmt.Errorf("garden/net/http: invalid trusted-types policy name %q", tok)
		}
		validated = append(validated, tok)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trustedTypesPolicies = validated
	return nil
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

func (s *SecurityHeaders) disableHeader(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.disabled == nil {
		s.disabled = map[string]bool{}
	}
	s.disabled[name] = true
}

func (s *SecurityHeaders) DisableCSP()               { s.disableHeader("csp") }
func (s *SecurityHeaders) DisableTrustedTypes()      { s.disableHeader("trusted-types") }
func (s *SecurityHeaders) DisableCOOP()              { s.disableHeader("coop") }
func (s *SecurityHeaders) DisableCOEP()              { s.disableHeader("coep") }
func (s *SecurityHeaders) DisableCORP()              { s.disableHeader("corp") }
func (s *SecurityHeaders) DisableHSTS()              { s.disableHeader("hsts") }
func (s *SecurityHeaders) DisableFrameOptions()      { s.disableHeader("frame") }
func (s *SecurityHeaders) DisableReferrerPolicy()    { s.disableHeader("referrer") }
func (s *SecurityHeaders) DisablePermissionsPolicy() { s.disableHeader("perms") }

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

func stripCSPDirective(csp, directive string) string {
	parts := strings.Split(csp, ";")
	kept := make([]string, 0, len(parts))
	lowerDir := strings.ToLower(directive)
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		if lower == lowerDir || strings.HasPrefix(lower, lowerDir+" ") {
			continue
		}
		kept = append(kept, trimmed)
	}
	return strings.Join(kept, "; ")
}

func stripUpgradeInsecureRequests(csp string) string {
	return stripCSPDirective(csp, "upgrade-insecure-requests")
}

func finalizeCSPPolicy(policy string, reportOnly bool, group, endpoint string) string {
	if reportOnly {
		policy = stripUpgradeInsecureRequests(policy)
	}
	if group != "" && endpoint != "" {
		if !strings.Contains(policy, "report-to") {
			policy += "; report-to " + group
		}
		if !strings.Contains(policy, "report-uri") {
			policy += "; report-uri " + endpoint
		}
	}
	return policy
}

// Apply sets the configured security headers on w. When nonce-based Strict CSP
// is active, Apply generates a fresh per-call nonce.
func (s *SecurityHeaders) Apply(w ResponseWriter) {
	s.applyWithNonce(w, "")
}

func (s *SecurityHeaders) applyWithNonce(w ResponseWriter, nonce string) {
	s.mu.RLock()
	customCSP := s.csp
	staticCSP := s.staticCSP
	allowlistCSP := s.allowlistCSP
	extraCSPs := append([]string(nil), s.extraCSPs...)
	ttPolicies := append([]string(nil), s.trustedTypesPolicies...)
	coop := effective(s.coop, DefaultCOOP)
	coep := effective(s.coep, DefaultCOEP)
	corp := effective(s.corp, DefaultCORP)
	hsts := effective(s.hsts, DefaultHSTS)
	frame := effective(s.frameOptions, DefaultFrameOptions)
	referrer := effective(s.referrerPolicy, DefaultReferrerPolicy)
	perms := effective(s.permissionsPolicy, DefaultPermissionsPolicy)
	disCSP := s.disabled["csp"]
	disTT := s.disabled["trusted-types"]
	disCOOP := s.disabled["coop"]
	disCOEP := s.disabled["coep"]
	disCORP := s.disabled["corp"]
	disHSTS := s.disabled["hsts"]
	disFrame := s.disabled["frame"]
	disReferrer := s.disabled["referrer"]
	disPerms := s.disabled["perms"]
	reportOnly := s.reportOnly
	group := s.reportGroup
	endpoint := s.reportEndpoint
	s.mu.RUnlock()

	var csp string
	if !disCSP {
		if customCSP != "" {
			csp = customCSP
		} else if staticCSP {
			csp = DefaultCSP
		} else {
			if nonce == "" {
				nonce = generateCSPNonce()
			}
			csp = buildDefaultStrictCSP(nonce)
		}
		if disTT {
			csp = stripCSPDirective(csp, "require-trusted-types-for")
			csp = stripCSPDirective(csp, "trusted-types")
		} else {
			if !strings.Contains(strings.ToLower(csp), "require-trusted-types-for") {
				csp += "; require-trusted-types-for 'script'"
			}
			if len(ttPolicies) > 0 && !strings.Contains(strings.ToLower(csp), "trusted-types ") {
				csp += "; trusted-types " + strings.Join(ttPolicies, " ")
			}
		}
		csp = finalizeCSPPolicy(csp, reportOnly, group, endpoint)
	}

	h := w.Header()
	if group != "" && endpoint != "" {
		h.Set("Reporting-Endpoints", fmt.Sprintf(`%s="%s"`, group, endpoint))
		if !disCOOP && !strings.Contains(coop, "report-to") {
			coop += fmt.Sprintf(`; report-to="%s"`, group)
		}
		if !disCOEP && !strings.Contains(coep, "report-to") {
			coep += fmt.Sprintf(`; report-to="%s"`, group)
		}
	}

	cspHeaderName := "Content-Security-Policy"
	if reportOnly {
		cspHeaderName = "Content-Security-Policy-Report-Only"
	}
	if !disCSP {
		h.Set(cspHeaderName, csp)
		if allowlistCSP != "" {
			h.Add(cspHeaderName, finalizeCSPPolicy(allowlistCSP, reportOnly, group, endpoint))
		}
		for _, extra := range extraCSPs {
			h.Add(cspHeaderName, finalizeCSPPolicy(extra, reportOnly, group, endpoint))
		}
	}

	if reportOnly {
		if !disCOOP {
			h.Set("Cross-Origin-Opener-Policy-Report-Only", coop)
		}
		if !disCOEP {
			h.Set("Cross-Origin-Embedder-Policy-Report-Only", coep)
		}
	} else {
		if !disCOOP {
			h.Set("Cross-Origin-Opener-Policy", coop)
		}
		if !disCOEP {
			h.Set("Cross-Origin-Embedder-Policy", coep)
		}
	}

	if !disCORP {
		h.Set("Cross-Origin-Resource-Policy", corp)
	}
	if !disHSTS {
		h.Set("Strict-Transport-Security", hsts)
	}
	h.Set("X-Content-Type-Options", "nosniff")
	if !disFrame {
		h.Set("X-Frame-Options", frame)
	}
	if !disReferrer {
		h.Set("Referrer-Policy", referrer)
	}
	if !disPerms {
		h.Set("Permissions-Policy", perms)
	}
}

// Handler wraps h with SecurityHeaders unless the request matches a bypass pattern.
// When nonce-based Strict CSP is active, a fresh cryptographic nonce is generated
// per request and attached to r.Context() (retrievable via CSPNonce(r.Context())).
func (s *SecurityHeaders) Handler(h Handler) Handler {
	return HandlerFunc(func(w ResponseWriter, r *Request) {
		s.mu.RLock()
		bypass := s.bypass
		needsNonce := !s.disabled["csp"] && s.csp == "" && !s.staticCSP
		s.mu.RUnlock()
		if bypass != nil {
			if _, pattern := bypass.Handler(r); pattern != "" {
				h.ServeHTTP(w, r)
				return
			}
		}
		var nonce string
		if needsNonce {
			nonce = generateCSPNonce()
			r = r.WithContext(withCSPNonce(r.Context(), nonce))
		}
		s.applyWithNonce(w, nonce)
		h.ServeHTTP(w, r)
	})
}

// ProtectHandler wraps h with default SecurityHeaders, ResourceIsolation
// (Fetch Metadata Resource & Framing Isolation), and http.CrossOriginProtection
// (Fetch Metadata CSRF defense).
func ProtectHandler(h Handler) Handler {
	return NewCrossOriginProtection().Handler(NewResourceIsolation().Handler(NewSecurityHeaders().Handler(h)))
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

// ServerOption customizes Server construction in NewServerWithOptions.
type ServerOption func(*serverOptions)

type serverOptions struct {
	secHeaders     *SecurityHeaders
	disableHeaders bool
	resIsolation   *ResourceIsolation
	disableRI      bool
	cop            *CrossOriginProtection
	disableCOP     bool
	hostValidation *HostValidation
}

// WithSecurityHeaders configures a custom SecurityHeaders middleware.
func WithSecurityHeaders(sec *SecurityHeaders) ServerOption {
	return func(o *serverOptions) {
		o.secHeaders = sec
		o.disableHeaders = sec == nil
	}
}

// WithoutSecurityHeaders disables automatic SecurityHeaders wrapping while
// retaining X-Content-Type-Options: nosniff.
func WithoutSecurityHeaders() ServerOption {
	return func(o *serverOptions) {
		o.secHeaders = nil
		o.disableHeaders = true
	}
}

// WithResourceIsolation configures a custom ResourceIsolation middleware.
func WithResourceIsolation(ri *ResourceIsolation) ServerOption {
	return func(o *serverOptions) {
		o.resIsolation = ri
		o.disableRI = ri == nil
	}
}

// WithoutResourceIsolation disables automatic Fetch Metadata Resource and
// Framing Isolation wrapping (e.g. for public/CORS APIs).
func WithoutResourceIsolation() ServerOption {
	return func(o *serverOptions) {
		o.resIsolation = nil
		o.disableRI = true
	}
}

// WithCrossOriginProtection configures a custom CrossOriginProtection middleware.
func WithCrossOriginProtection(cop *CrossOriginProtection) ServerOption {
	return func(o *serverOptions) {
		o.cop = cop
		o.disableCOP = cop == nil
	}
}

// WithoutCrossOriginProtection disables automatic CrossOriginProtection
// (e.g. for CORS APIs using bearer tokens or explicit CORS middleware).
func WithoutCrossOriginProtection() ServerOption {
	return func(o *serverOptions) {
		o.cop = nil
		o.disableCOP = true
	}
}

// WithAllowedHosts enables Hostname Validation accepting only the given
// compile-time constant hostnames or host:port pairs.
func WithAllowedHosts(hosts ...stringConstant) ServerOption {
	return func(o *serverOptions) {
		o.hostValidation = NewHostValidation(hosts...)
	}
}

// WithHostValidation configures a custom HostValidation middleware.
func WithHostValidation(hv *HostValidation) ServerOption {
	return func(o *serverOptions) {
		o.hostValidation = hv
	}
}

// NewServer constructs a hardened Server bound to addr. handler is wrapped with
// ProtectHandler (SecurityHeaders + ResourceIsolation + CrossOriginProtection)
// automatically.
func NewServer(addr string, handler Handler) *Server {
	return NewServerWithOptions(addr, handler)
}

// NewAPIServer constructs a hardened Server suited for token-authenticated JSON
// or CORS APIs: mandatory timeouts, header caps, TLS 1.3 default, and
// X-Content-Type-Options: nosniff, without browser-oriented CSP/COOP/COEP or
// Fetch Metadata CSRF/Resource Isolation rejection.
func NewAPIServer(addr string, handler Handler) *Server {
	return NewServerWithOptions(addr, handler, WithoutSecurityHeaders(), WithoutResourceIsolation(), WithoutCrossOriginProtection())
}

// NewReportOnlyServer constructs a Server suited for incremental migration:
// SecurityHeaders and ResourceIsolation run in Report-Only mode, enforcing-only
// headers without Report-Only equivalents are disabled, and CrossOriginProtection
// is omitted so existing behavior is not broken while migrating.
func NewReportOnlyServer(addr string, handler Handler) *Server {
	sec := NewSecurityHeaders()
	sec.SetReportOnly(true)
	sec.DisableCORP()
	sec.DisableHSTS()
	sec.DisableFrameOptions()
	sec.DisableReferrerPolicy()
	sec.DisablePermissionsPolicy()

	ri := NewResourceIsolation()
	ri.SetReportOnly(true)

	return NewServerWithOptions(addr, handler, WithSecurityHeaders(sec), WithResourceIsolation(ri), WithoutCrossOriginProtection())
}

// NewServerWithOptions constructs a hardened Server bound to addr with custom
// middleware options.
func NewServerWithOptions(addr string, handler Handler, opts ...ServerOption) *Server {
	if handler == nil {
		panic("garden/net/http: nil handler")
	}
	cfg := serverOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	h := handler
	if cfg.disableHeaders {
		inner := h
		h = HandlerFunc(func(w ResponseWriter, r *Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			inner.ServeHTTP(w, r)
		})
	} else {
		sec := cfg.secHeaders
		if sec == nil {
			sec = NewSecurityHeaders()
		}
		h = sec.Handler(h)
	}
	if !cfg.disableRI {
		ri := cfg.resIsolation
		if ri == nil {
			ri = NewResourceIsolation()
		}
		h = ri.Handler(h)
	}
	if !cfg.disableCOP {
		cop := cfg.cop
		if cop == nil {
			cop = NewCrossOriginProtection()
		}
		h = cop.Handler(h)
	}
	if cfg.hostValidation != nil {
		h = cfg.hostValidation.Handler(h)
	}
	return &Server{
		inner: &stdhttp.Server{
			Addr:              addr,
			Handler:           h,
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

// SetTLSConfig applies a hardened garden/crypto/tls.Config (enforcing
// MinVersion >= TLS 1.2 and InsecureSkipVerify=false) so callers do not need
// to import stdlib crypto/tls.
func (s *Server) SetTLSConfig(cfg *gardentls.Config) error {
	if cfg == nil {
		return errors.New("garden/net/http: nil TLS config")
	}
	s.inner.TLSConfig = cfg.CloneStdConfig()
	return nil
}

// SetBaseContext configures BaseContext on the underlying net/http.Server.
func (s *Server) SetBaseContext(fn func(net.Listener) context.Context) {
	s.inner.BaseContext = fn
}

// SetConnContext configures ConnContext on the underlying net/http.Server.
func (s *Server) SetConnContext(fn func(context.Context, net.Conn) context.Context) {
	s.inner.ConnContext = fn
}

// SetErrorLog configures ErrorLog on the underlying net/http.Server.
func (s *Server) SetErrorLog(logger *log.Logger) {
	s.inner.ErrorLog = logger
}

// Unwrap returns the underlying *net/http.Server for ecosystem interoperability.
func (s *Server) Unwrap() *stdhttp.Server {
	return s.inner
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
func (s *Server) Serve(l gardennet.Listener) error { return s.inner.Serve(l) }
func (s *Server) ServeTLS(l gardennet.Listener, certFile, keyFile gardenos.TrustedPath) error {
	return s.inner.ServeTLS(l, certFile.String(), keyFile.String())
}
func (s *Server) Shutdown(ctx context.Context) error { return s.inner.Shutdown(ctx) }
func (s *Server) Close() error                       { return s.inner.Close() }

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
			MinVersion: tls.VersionTLS13,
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
				req.Header.Del("Proxy-Authorization")
				req.Header.Del("Cookie")
			}
			return nil
		},
	}
	return &Client{inner: c, dialer: dialer}
}

// SetTLSConfig applies a hardened garden/crypto/tls.Config to the client transport.
func (c *Client) SetTLSConfig(cfg *gardentls.Config) error {
	if cfg == nil {
		return errors.New("garden/net/http: nil TLS config")
	}
	if tr, ok := c.inner.Transport.(*stdhttp.Transport); ok {
		tr.TLSClientConfig = cfg.CloneStdConfig()
		return nil
	}
	return errors.New("garden/net/http: transport does not support SetTLSConfig")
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

// Unwrap returns the underlying *net/http.Client for ecosystem interoperability.
func (c *Client) Unwrap() *stdhttp.Client {
	return c.inner
}

// NewRequestWithContext constructs a request targeting a validated TrustedURL.
// Context-free NewRequest is intentionally omitted.
func NewRequestWithContext(ctx context.Context, method string, target url.TrustedURL, body io.Reader) (*Request, error) {
	if ctx == nil {
		return nil, errors.New("garden/net/http: nil context")
	}
	return stdhttp.NewRequestWithContext(ctx, method, target.String(), body)
}
