// Package zlib provides a hardened replacement for compress/zlib that enforces
// a mandatory upper bound on decompressed bytes to defend against decompression bombs.
package zlib

import (
	stdzlib "compress/zlib"
	"errors"
	"io"
)

// DefaultMaxDecompressedBytes is the default decompression cap (64 MiB).
const DefaultMaxDecompressedBytes int64 = 64 << 20

// ErrDecompressionLimitExceeded is returned when decompressed output exceeds the configured cap.
var ErrDecompressionLimitExceeded = errors.New("garden/compress/zlib: decompression limit exceeded")

type (
	Writer   = stdzlib.Writer
	Resetter = stdzlib.Resetter
)

const (
	NoCompression      = stdzlib.NoCompression
	BestSpeed          = stdzlib.BestSpeed
	BestCompression    = stdzlib.BestCompression
	DefaultCompression = stdzlib.DefaultCompression
	HuffmanOnly        = stdzlib.HuffmanOnly
)

var (
	NewWriter          = stdzlib.NewWriter
	NewWriterLevel     = stdzlib.NewWriterLevel
	NewWriterLevelDict = stdzlib.NewWriterLevelDict
	ErrChecksum        = stdzlib.ErrChecksum
	ErrDictionary      = stdzlib.ErrDictionary
	ErrHeader          = stdzlib.ErrHeader
)

// Reader wraps a zlib io.ReadCloser with a strict decompressed byte limit.
type Reader struct {
	inner     io.ReadCloser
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
		return nil, errors.New("garden/compress/zlib: maxBytes must be positive")
	}
	zr, err := stdzlib.NewReader(r)
	if err != nil {
		return nil, err
	}
	return &Reader{inner: zr, limit: maxBytes, remaining: maxBytes}, nil
}

// NewReaderDict creates a Reader with a preset dictionary capped at DefaultMaxDecompressedBytes.
func NewReaderDict(r io.Reader, dict []byte) (*Reader, error) {
	return NewReaderDictWithLimit(r, dict, DefaultMaxDecompressedBytes)
}

// NewReaderDictWithLimit creates a Reader with a preset dictionary capped at maxBytes.
func NewReaderDictWithLimit(r io.Reader, dict []byte, maxBytes int64) (*Reader, error) {
	if maxBytes <= 0 {
		return nil, errors.New("garden/compress/zlib: maxBytes must be positive")
	}
	zr, err := stdzlib.NewReaderDict(r, dict)
	if err != nil {
		return nil, err
	}
	return &Reader{inner: zr, limit: maxBytes, remaining: maxBytes}, nil
}

func (r *Reader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		var probe [1]byte
		n, err := r.inner.Read(probe[:])
		if n > 0 || err == nil {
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

func (r *Reader) Reset(src io.Reader, dict []byte) error {
	r.remaining = r.limit
	if res, ok := r.inner.(stdzlib.Resetter); ok {
		return res.Reset(src, dict)
	}
	return errors.New("garden/compress/zlib: underlying reader does not implement Resetter")
}

func (r *Reader) Close() error { return r.inner.Close() }
