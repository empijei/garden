// Package flate provides a hardened replacement for compress/flate that enforces
// a mandatory upper bound on decompressed bytes to defend against decompression bombs.
package flate

import (
	stdflate "compress/flate"
	"errors"
	"io"
)

// DefaultMaxDecompressedBytes is the default decompression cap (64 MiB).
const DefaultMaxDecompressedBytes int64 = 64 << 20

// ErrDecompressionLimitExceeded is returned when decompressed output exceeds the configured cap.
var ErrDecompressionLimitExceeded = errors.New("garden/compress/flate: decompression limit exceeded")

type (
	Writer            = stdflate.Writer
	Reader            = stdflate.Reader
	Resetter          = stdflate.Resetter
	CorruptInputError = stdflate.CorruptInputError
	InternalError     = stdflate.InternalError
	ReadError         = stdflate.ReadError
	WriteError        = stdflate.WriteError
)

const (
	NoCompression      = stdflate.NoCompression
	BestSpeed          = stdflate.BestSpeed
	BestCompression    = stdflate.BestCompression
	DefaultCompression = stdflate.DefaultCompression
	HuffmanOnly        = stdflate.HuffmanOnly
)

var (
	NewWriter     = stdflate.NewWriter
	NewWriterDict = stdflate.NewWriterDict
)

// LimitedReader wraps a flate io.ReadCloser with a strict decompressed byte limit.
type LimitedReader struct {
	inner     io.ReadCloser
	limit     int64
	remaining int64
}

// NewReader creates a LimitedReader capped at DefaultMaxDecompressedBytes.
func NewReader(r io.Reader) *LimitedReader {
	lr, _ := NewReaderWithLimit(r, DefaultMaxDecompressedBytes)
	return lr
}

// NewReaderWithLimit creates a LimitedReader capped at maxBytes (must be > 0).
func NewReaderWithLimit(r io.Reader, maxBytes int64) (*LimitedReader, error) {
	if maxBytes <= 0 {
		return nil, errors.New("garden/compress/flate: maxBytes must be positive")
	}
	return &LimitedReader{
		inner:     stdflate.NewReader(r),
		limit:     maxBytes,
		remaining: maxBytes,
	}, nil
}

// NewReaderDict creates a LimitedReader with a preset dictionary capped at DefaultMaxDecompressedBytes.
func NewReaderDict(r io.Reader, dict []byte) *LimitedReader {
	lr, _ := NewReaderDictWithLimit(r, dict, DefaultMaxDecompressedBytes)
	return lr
}

// NewReaderDictWithLimit creates a LimitedReader with a preset dictionary capped at maxBytes.
func NewReaderDictWithLimit(r io.Reader, dict []byte, maxBytes int64) (*LimitedReader, error) {
	if maxBytes <= 0 {
		return nil, errors.New("garden/compress/flate: maxBytes must be positive")
	}
	return &LimitedReader{
		inner:     stdflate.NewReaderDict(r, dict),
		limit:     maxBytes,
		remaining: maxBytes,
	}, nil
}

func (r *LimitedReader) Read(p []byte) (int, error) {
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

func (r *LimitedReader) Reset(src io.Reader, dict []byte) error {
	r.remaining = r.limit
	if res, ok := r.inner.(stdflate.Resetter); ok {
		return res.Reset(src, dict)
	}
	return errors.New("garden/compress/flate: underlying reader does not implement Resetter")
}

func (r *LimitedReader) Close() error { return r.inner.Close() }
