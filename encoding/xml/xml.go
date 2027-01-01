// Package xml provides a hardened replacement for encoding/xml enforcing size
// bounds, element nesting depth limits, empty Entity maps, and rejecting
// DOCTYPE/ENTITY directives to prevent entity-expansion ("Billion Laughs") attacks.
package xml

import (
	"bytes"
	stdxml "encoding/xml"
	"errors"
	"fmt"
	"io"
)

const (
	// DefaultMaxBytes is the default maximum XML payload size (4 MiB).
	DefaultMaxBytes int64 = 4 << 20
	// DefaultMaxDepth is the default maximum XML element nesting depth.
	DefaultMaxDepth = 128
)

var (
	ErrInputTooLarge    = errors.New("garden/encoding/xml: input exceeds maximum size")
	ErrMaxDepthExceeded = errors.New("garden/encoding/xml: element nesting depth exceeded")
	ErrDirectiveBlocked = errors.New("garden/encoding/xml: DOCTYPE/ENTITY directive is forbidden")
)

type (
	Name         = stdxml.Name
	Attr         = stdxml.Attr
	StartElement = stdxml.StartElement
	EndElement   = stdxml.EndElement
	CharData     = stdxml.CharData
	Encoder      = stdxml.Encoder
)

var (
	Marshal       = stdxml.Marshal
	MarshalIndent = stdxml.MarshalIndent
	NewEncoder    = stdxml.NewEncoder
)

// Unmarshal safely validates and decodes XML data into v using DefaultMaxBytes
// and DefaultMaxDepth.
func Unmarshal(data []byte, v any) error {
	return UnmarshalWithLimits(data, DefaultMaxBytes, DefaultMaxDepth, v)
}

// UnmarshalWithLimits validates data against maxBytes, maxDepth, and forbidden
// DOCTYPE/ENTITY directives before decoding into v.
func UnmarshalWithLimits(data []byte, maxBytes int64, maxDepth int, v any) error {
	if maxBytes <= 0 || maxDepth <= 0 {
		return errors.New("garden/encoding/xml: limits must be positive")
	}
	if int64(len(data)) > maxBytes {
		return fmt.Errorf("%w: %d > %d", ErrInputTooLarge, len(data), maxBytes)
	}
	if err := validateXML(data, maxDepth); err != nil {
		return err
	}
	dec := stdxml.NewDecoder(bytes.NewReader(data))
	dec.Entity = map[string]string{}
	return dec.Decode(v)
}

// NewDecoder returns a validated XML decoder enforcing DefaultMaxBytes and DefaultMaxDepth.
func NewDecoder(r io.Reader) (*stdxml.Decoder, error) {
	return NewDecoderWithLimits(r, DefaultMaxBytes, DefaultMaxDepth)
}

// NewDecoderWithLimits reads at most maxBytes from r, checks for forbidden
// directives and excessive nesting depth, and returns a hardened decoder.
func NewDecoderWithLimits(r io.Reader, maxBytes int64, maxDepth int) (*stdxml.Decoder, error) {
	if maxBytes <= 0 || maxDepth <= 0 {
		return nil, errors.New("garden/encoding/xml: limits must be positive")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrInputTooLarge, maxBytes)
	}
	if err := validateXML(data, maxDepth); err != nil {
		return nil, err
	}
	dec := stdxml.NewDecoder(bytes.NewReader(data))
	dec.Entity = map[string]string{}
	return dec, nil
}

func validateXML(data []byte, maxDepth int) error {
	dec := stdxml.NewDecoder(bytes.NewReader(data))
	dec.Entity = map[string]string{}
	depth := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case stdxml.Directive:
			upper := bytes.ToUpper(bytes.TrimSpace([]byte(t)))
			if bytes.HasPrefix(upper, []byte("DOCTYPE")) || bytes.HasPrefix(upper, []byte("ENTITY")) {
				return ErrDirectiveBlocked
			}
		case stdxml.StartElement:
			depth++
			if depth > maxDepth {
				return fmt.Errorf("%w: depth > %d", ErrMaxDepthExceeded, maxDepth)
			}
		case stdxml.EndElement:
			depth--
		}
	}
}
