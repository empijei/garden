// Package slog provides a hardened replacement for log/slog that sanitizes
// control characters and ANSI escape sequences (mitigating CRLF/log injection)
// and provides Secret[T] for automatic redaction across logs, fmt, and JSON.
package slog

import (
	"context"
	"encoding/json"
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
	New         = stdslog.New
	String      = stdslog.String
	Int         = stdslog.Int
	Int64       = stdslog.Int64
	Uint64      = stdslog.Uint64
	Float64     = stdslog.Float64
	Bool        = stdslog.Bool
	Duration    = stdslog.Duration
	Time        = stdslog.Time
	Any         = stdslog.Any
	Group       = stdslog.Group
	StringValue = stdslog.StringValue
	GroupValue  = stdslog.GroupValue
)

// SanitizeString escapes CR, LF, ESC (ANSI escape sequences), and other ASCII
// control characters so untrusted values cannot forge log lines or manipulate terminals.
func SanitizeString(s string) string {
	var b strings.Builder
	needsEscape := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			needsEscape = true
			break
		}
	}
	if !needsEscape {
		return s
	}
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case 0x1b:
			b.WriteString(`\x1b`)
		default:
			if c < 0x20 || c == 0x7f {
				b.WriteString(`\x`)
				hex := strconv.FormatUint(uint64(c), 16)
				if len(hex) == 1 {
					b.WriteByte('0')
				}
				b.WriteString(hex)
			} else {
				b.WriteByte(c)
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
