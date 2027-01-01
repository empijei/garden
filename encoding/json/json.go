// Package json provides a hardened replacement for encoding/json with
// size-bounded decoding, DisallowUnknownFields enabled by default, and
// trailing-token rejection.
package json

import (
	"bytes"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"io"
)

// DefaultMaxBytes is the default maximum JSON payload size (10 MiB).
const DefaultMaxBytes int64 = 10 << 20

// ErrInputTooLarge is returned when input exceeds the configured size limit.
var ErrInputTooLarge = errors.New("garden/encoding/json: input exceeds maximum size")

type (
	RawMessage            = stdjson.RawMessage
	Number                = stdjson.Number
	Marshaler             = stdjson.Marshaler
	Unmarshaler           = stdjson.Unmarshaler
	Encoder               = stdjson.Encoder
	Decoder               = stdjson.Decoder
	SyntaxError           = stdjson.SyntaxError
	UnmarshalTypeError    = stdjson.UnmarshalTypeError
	MarshalerError        = stdjson.MarshalerError
	InvalidUnmarshalError = stdjson.InvalidUnmarshalError
)

var (
	Marshal       = stdjson.Marshal
	MarshalIndent = stdjson.MarshalIndent
	NewEncoder    = stdjson.NewEncoder
	Compact       = stdjson.Compact
	Indent        = stdjson.Indent
	HTMLEscape    = stdjson.HTMLEscape
	Valid         = stdjson.Valid
)

// Unmarshal decodes data into v enforcing DefaultMaxBytes, DisallowUnknownFields,
// and forbidding trailing JSON tokens.
func Unmarshal(data []byte, v any) error {
	return UnmarshalLenient(data, DefaultMaxBytes, false, v)
}

// UnmarshalAllowUnknown decodes data into v enforcing DefaultMaxBytes and
// forbidding trailing JSON tokens, while permitting unknown fields for
// forward-compatible API clients.
func UnmarshalAllowUnknown(data []byte, v any) error {
	return UnmarshalLenient(data, DefaultMaxBytes, true, v)
}

// UnmarshalLenient decodes data into v with an explicit byte limit and optional
// allowance for unknown fields.
func UnmarshalLenient(data []byte, maxBytes int64, allowUnknown bool, v any) error {
	if maxBytes <= 0 {
		return errors.New("garden/encoding/json: maxBytes must be positive")
	}
	if int64(len(data)) > maxBytes {
		return fmt.Errorf("%w: %d > %d", ErrInputTooLarge, len(data), maxBytes)
	}
	dec := stdjson.NewDecoder(bytes.NewReader(data))
	if !allowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(v); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("garden/encoding/json: unexpected trailing JSON data")
	}
	return nil
}

type byteLimitReader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (l *byteLimitReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, ErrInputTooLarge
	}
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			l.exceeded = true
			return 0, ErrInputTooLarge
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.remaining+1 {
		p = p[:l.remaining+1]
	}
	n, err := l.r.Read(p)
	if int64(n) > l.remaining {
		l.exceeded = true
		l.remaining = 0
		return 0, ErrInputTooLarge
	}
	l.remaining -= int64(n)
	return n, err
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// NewDecoder returns a streaming strict Decoder with DisallowUnknownFields
// enabled that enforces DefaultMaxBytes without reading the entire stream upfront.
// If r is nil, the error is deferred until the first Decode call.
func NewDecoder(r io.Reader) *Decoder {
	if r == nil {
		dec := stdjson.NewDecoder(errReader{err: errors.New("garden/encoding/json: nil reader")})
		dec.DisallowUnknownFields()
		return dec
	}
	dec := stdjson.NewDecoder(&byteLimitReader{r: r, remaining: DefaultMaxBytes})
	dec.DisallowUnknownFields()
	return dec
}

// NewDecoderWithLimit returns a streaming strict Decoder that returns
// ErrInputTooLarge if more than maxBytes are read from r.
func NewDecoderWithLimit(r io.Reader, maxBytes int64) (*Decoder, error) {
	if r == nil {
		return nil, errors.New("garden/encoding/json: nil reader")
	}
	if maxBytes <= 0 {
		return nil, errors.New("garden/encoding/json: maxBytes must be positive")
	}
	dec := stdjson.NewDecoder(&byteLimitReader{r: r, remaining: maxBytes})
	dec.DisallowUnknownFields()
	return dec, nil
}
