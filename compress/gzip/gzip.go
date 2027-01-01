// Package gzip provides a hardened replacement for compress/gzip that enforces
// a mandatory upper bound on decompressed bytes to defend against gzip bombs.
package gzip

import (
	stdgzip "compress/gzip"
	"errors"
	"io"
)

// DefaultMaxDecompressedBytes is the default decompression cap (64 MiB).
const DefaultMaxDecompressedBytes int64 = 64 << 20

// ErrDecompressionLimitExceeded is returned when decompressed output exceeds the configured cap.
var ErrDecompressionLimitExceeded = errors.New("garden/compress/gzip: decompression limit exceeded")

type (
	Header = stdgzip.Header
	Writer = stdgzip.Writer
)

const (
	NoCompression      = stdgzip.NoCompression
	BestSpeed          = stdgzip.BestSpeed
	BestCompression    = stdgzip.BestCompression
	DefaultCompression = stdgzip.DefaultCompression
	HuffmanOnly        = stdgzip.HuffmanOnly
)

var (
	NewWriter      = stdgzip.NewWriter
	NewWriterLevel = stdgzip.NewWriterLevel
	ErrChecksum    = stdgzip.ErrChecksum
	ErrHeader      = stdgzip.ErrHeader
)

// Reader wraps *compress/gzip.Reader with a strict decompressed byte limit.
type Reader struct {
	inner     *stdgzip.Reader
	limit     int64
	remaining int64
}

// NewReader creates a Reader capped at DefaultMaxDecompressedBytes.
func NewReader(r io.Reader) (*Reader, error) {
	return NewReaderWithLimit(r, DefaultMaxDecompressedBytes)
}

// NewReaderWithLimit creates a Reader capped at maxBytes (must be > 0).
func NewReaderWithLimit(r io.Reader, maxBytes int64) (*Reader, error) {
	if maxBytes <= 0 {
		return nil, errors.New("garden/compress/gzip: maxBytes must be positive")
	}
	gr, err := stdgzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	return &Reader{
		inner:     gr,
		limit:     maxBytes,
		remaining: maxBytes,
	}, nil
}

func (r *Reader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		var probe [1]byte
		n, err := r.inner.Read(probe[:])
		if n > 0 {
			return 0, ErrDecompressionLimitExceeded
		}
		if err == nil {
			return 0, ErrDecompressionLimitExceeded
		}
		return 0, err
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	n, err := r.inner.Read(p)
	r.remaining -= int64(n)
	return n, err
}

func (r *Reader) Reset(src io.Reader) error {
	r.remaining = r.limit
	return r.inner.Reset(src)
}

func (r *Reader) Header() Header              { return r.inner.Header }
func (r *Reader) Multistream(ok bool)         { r.inner.Multistream(ok) }
func (r *Reader) Close() error                { return r.inner.Close() }
