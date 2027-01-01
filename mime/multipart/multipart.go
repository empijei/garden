// Package multipart provides a hardened replacement for mime/multipart that
// enforces part-count and byte-size limits to prevent memory and disk
// exhaustion from malicious multipart uploads.
package multipart

import (
	"errors"
	"fmt"
	"io"
	stdmp "mime/multipart"
)

const (
	// DefaultMaxTotalBytes caps the total multipart stream size (32 MiB).
	DefaultMaxTotalBytes int64 = 32 << 20
	// DefaultMaxMemory caps in-memory buffering in ReadForm (8 MiB).
	DefaultMaxMemory int64 = 8 << 20
	// DefaultMaxParts caps the number of parts read from a single multipart stream.
	DefaultMaxParts = 1000
)

var (
	ErrStreamTooLarge = errors.New("garden/mime/multipart: multipart stream exceeds byte limit")
	ErrTooManyParts   = errors.New("garden/mime/multipart: multipart part count exceeds limit")
	ErrMessageTooLarge = stdmp.ErrMessageTooLarge
)

type (
	File       = stdmp.File
	FileHeader = stdmp.FileHeader
	Form       = stdmp.Form
	Part       = stdmp.Part
	Writer     = stdmp.Writer
)

var NewWriter = stdmp.NewWriter

type limitedStream struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (l *limitedStream) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 || err == nil {
			l.exceeded = true
			return 0, ErrStreamTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

// Reader wraps *mime/multipart.Reader enforcing byte and part count caps.
type Reader struct {
	inner    *stdmp.Reader
	stream   *limitedStream
	maxParts int
	parts    int
}

// NewReader creates a bounded multipart Reader using DefaultMaxTotalBytes and DefaultMaxParts.
func NewReader(r io.Reader, boundary string) *Reader {
	rd, _ := NewReaderWithLimits(r, boundary, DefaultMaxTotalBytes, DefaultMaxParts)
	return rd
}

// NewReaderWithLimits creates a bounded multipart Reader with explicit caps.
func NewReaderWithLimits(r io.Reader, boundary string, maxTotalBytes int64, maxParts int) (*Reader, error) {
	if maxTotalBytes <= 0 || maxParts <= 0 {
		return nil, errors.New("garden/mime/multipart: limits must be positive")
	}
	ls := &limitedStream{r: r, remaining: maxTotalBytes}
	return &Reader{
		inner:    stdmp.NewReader(ls, boundary),
		stream:   ls,
		maxParts: maxParts,
	}, nil
}

// NextPart returns the next part while enforcing maxParts and maxTotalBytes.
func (r *Reader) NextPart() (*Part, error) {
	p, err := r.inner.NextPart()
	if err != nil {
		if r.stream.exceeded {
			return nil, ErrStreamTooLarge
		}
		return nil, err
	}
	r.parts++
	if r.parts > r.maxParts {
		return nil, fmt.Errorf("%w: exceeds %d parts", ErrTooManyParts, r.maxParts)
	}
	return p, nil
}

// ReadForm parses the multipart form capping memory to min(maxMemory, DefaultMaxMemory)
// and enforcing the Reader's total byte limit.
func (r *Reader) ReadForm(maxMemory int64) (*Form, error) {
	if maxMemory <= 0 || maxMemory > DefaultMaxMemory {
		maxMemory = DefaultMaxMemory
	}
	f, err := r.inner.ReadForm(maxMemory)
	if err != nil {
		if r.stream.exceeded {
			return nil, ErrStreamTooLarge
		}
		return nil, err
	}
	totalParts := 0
	for _, vals := range f.Value {
		totalParts += len(vals)
	}
	for _, files := range f.File {
		totalParts += len(files)
	}
	if totalParts > r.maxParts {
		_ = f.RemoveAll()
		return nil, fmt.Errorf("%w: %d > %d", ErrTooManyParts, totalParts, r.maxParts)
	}
	return f, nil
}
