// Package slog provides a hardened replacement for log/slog that sanitizes
// control characters and ANSI escape sequences (mitigating CRLF/log injection)
// and provides Secret[T] for automatic redaction across logs, fmt, and JSON.
package slog

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	stdslog "log/slog"
	"strconv"
	"strings"
)

type (
	Level          = stdslog.Level
	LevelVar       = stdslog.LevelVar
	Attr           = stdslog.Attr
	Value          = stdslog.Value
	Kind           = stdslog.Kind
	Record         = stdslog.Record
	Handler        = stdslog.Handler
	HandlerOptions = stdslog.HandlerOptions
	TextHandler    = stdslog.TextHandler
	JSONHandler    = stdslog.JSONHandler
	Source         = stdslog.Source
	Logger         = stdslog.Logger
	LogValuer      = stdslog.LogValuer
)

const (
	LevelDebug = stdslog.LevelDebug
	LevelInfo  = stdslog.LevelInfo
	LevelWarn  = stdslog.LevelWarn
	LevelError = stdslog.LevelError

	KindAny       = stdslog.KindAny
	KindBool      = stdslog.KindBool
	KindDuration  = stdslog.KindDuration
	KindFloat64   = stdslog.KindFloat64
	KindInt64     = stdslog.KindInt64
	KindString    = stdslog.KindString
	KindTime      = stdslog.KindTime
	KindUint64    = stdslog.KindUint64
	KindGroup     = stdslog.KindGroup
	KindLogValuer = stdslog.KindLogValuer
)

var (
	New           = stdslog.New
	Default       = stdslog.Default
	SetDefault    = stdslog.SetDefault
	Debug         = stdslog.Debug
	DebugContext  = stdslog.DebugContext
	Info          = stdslog.Info
	InfoContext   = stdslog.InfoContext
	Warn          = stdslog.Warn
	WarnContext   = stdslog.WarnContext
	Error         = stdslog.Error
	ErrorContext  = stdslog.ErrorContext
	Log           = stdslog.Log
	LogAttrs      = stdslog.LogAttrs
	With          = stdslog.With
	NewLogLogger  = stdslog.NewLogLogger
	String        = stdslog.String
	Int           = stdslog.Int
	Int64         = stdslog.Int64
	Uint64        = stdslog.Uint64
	Float64       = stdslog.Float64
	Bool          = stdslog.Bool
	Duration      = stdslog.Duration
	Time          = stdslog.Time
	Any           = stdslog.Any
	Group         = stdslog.Group
	AnyValue      = stdslog.AnyValue
	BoolValue     = stdslog.BoolValue
	DurationValue = stdslog.DurationValue
	Float64Value  = stdslog.Float64Value
	IntValue      = stdslog.IntValue
	Int64Value    = stdslog.Int64Value
	StringValue   = stdslog.StringValue
	TimeValue     = stdslog.TimeValue
	Uint64Value   = stdslog.Uint64Value
	GroupValue    = stdslog.GroupValue
)

func isControlOrBidiRune(r rune) bool {
	if r < 0x20 || r == 0x7f {
		return true
	}
	// C1 control characters (includes U+0085 NEL and U+009B CSI).
	if r >= 0x80 && r <= 0x9f {
		return true
	}
	// Unicode line/paragraph separators.
	if r == 0x2028 || r == 0x2029 {
		return true
	}
	// Unicode bidirectional override / isolate characters.
	if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
		return true
	}
	return false
}

// SanitizeString escapes CR, LF, ESC (ANSI escape sequences), ASCII/C1 control
// characters, Unicode line/paragraph separators, and bidi overrides so untrusted
// values cannot forge log lines or manipulate terminals.
func SanitizeString(s string) string {
	needsEscape := false
	for _, r := range s {
		if isControlOrBidiRune(r) {
			needsEscape = true
			break
		}
	}
	if !needsEscape {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		switch r {
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case 0x1b:
			b.WriteString(`\x1b`)
		default:
			if isControlOrBidiRune(r) {
				if r <= 0xff {
					b.WriteString(`\x`)
					hex := strconv.FormatUint(uint64(r), 16)
					if len(hex) == 1 {
						b.WriteByte('0')
					}
					b.WriteString(hex)
				} else {
					b.WriteString(`\u`)
					hex := strconv.FormatUint(uint64(r), 16)
					for len(hex) < 4 {
						hex = "0" + hex
					}
					b.WriteString(hex)
				}
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// NewJSONHandler returns a JSON slog handler wrapped in NewSanitizingHandler.
func NewJSONHandler(w io.Writer, opts *HandlerOptions) Handler {
	return NewSanitizingHandler(stdslog.NewJSONHandler(w, opts))
}

// NewTextHandler returns a text slog handler wrapped in NewSanitizingHandler.
func NewTextHandler(w io.Writer, opts *HandlerOptions) Handler {
	return NewSanitizingHandler(stdslog.NewTextHandler(w, opts))
}

// NewSanitizingHandler wraps inner so every message, attribute key, string
// value, nested group, and resolved LogValuer string is sanitized.
func NewSanitizingHandler(inner Handler) Handler {
	return &sanitizingHandler{inner: inner}
}

type sanitizingHandler struct {
	inner Handler
}

func (h *sanitizingHandler) Enabled(ctx context.Context, lvl Level) bool {
	return h.inner.Enabled(ctx, lvl)
}

func (h *sanitizingHandler) Handle(ctx context.Context, r Record) error {
	clean := stdslog.NewRecord(r.Time, r.Level, SanitizeString(r.Message), r.PC)
	r.Attrs(func(a Attr) bool {
		clean.AddAttrs(sanitizeAttr(a))
		return true
	})
	return h.inner.Handle(ctx, clean)
}

func (h *sanitizingHandler) WithAttrs(attrs []Attr) Handler {
	clean := make([]Attr, len(attrs))
	for i, a := range attrs {
		clean[i] = sanitizeAttr(a)
	}
	return &sanitizingHandler{inner: h.inner.WithAttrs(clean)}
}

func (h *sanitizingHandler) WithGroup(name string) Handler {
	return &sanitizingHandler{inner: h.inner.WithGroup(SanitizeString(name))}
}

func sanitizeAttr(a Attr) Attr {
	return Attr{
		Key:   SanitizeString(a.Key),
		Value: sanitizeValue(a.Value),
	}
}

func sanitizeValue(v Value) Value {
	v = v.Resolve()
	switch v.Kind() {
	case KindString:
		return StringValue(SanitizeString(v.String()))
	case KindGroup:
		attrs := v.Group()
		clean := make([]Attr, len(attrs))
		for i, a := range attrs {
			clean[i] = sanitizeAttr(a)
		}
		return GroupValue(clean...)
	case KindAny:
		switch val := v.Any().(type) {
		case error:
			return StringValue(SanitizeString(val.Error()))
		case fmt.Stringer:
			return StringValue(SanitizeString(val.String()))
		}
		return v
	default:
		return v
	}
}

const redactedText = "[REDACTED]"

// Secret wraps a sensitive value so it automatically redacts as "[REDACTED]" in
// slog logs, fmt output (%v, %s, %#v), and JSON marshaling.
type Secret[T any] struct {
	val T
}

// NewSecret wraps val in a Secret.
func NewSecret[T any](val T) Secret[T] {
	return Secret[T]{val: val}
}

// Expose returns the underlying secret value. Every call site is auditable.
func (s Secret[T]) Expose() T { return s.val }

func (Secret[T]) LogValue() Value              { return StringValue(redactedText) }
func (Secret[T]) String() string               { return redactedText }
func (Secret[T]) GoString() string             { return redactedText }
func (Secret[T]) MarshalJSON() ([]byte, error) { return json.Marshal(redactedText) }
func (Secret[T]) MarshalText() ([]byte, error) { return []byte(redactedText), nil }
