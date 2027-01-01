// Package csv provides a hardened replacement for encoding/csv that enforces
// input size/record caps on reads and neutralizes spreadsheet formula injection
// (cells starting with '=', '+', '-', '@', '\t', or '\r') on writes by default.
package csv

import (
	stdcsv "encoding/csv"
	"errors"
	"fmt"
	"io"
)

const (
	// DefaultMaxBytes caps total CSV input size read by Reader (10 MiB).
	DefaultMaxBytes int64 = 10 << 20
	// DefaultMaxRecords caps total CSV records returned by ReadAll.
	DefaultMaxRecords = 100_000
)

var (
	ErrInputTooLarge   = errors.New("garden/encoding/csv: input exceeds maximum size")
	ErrTooManyRecords  = errors.New("garden/encoding/csv: record count exceeds limit")
	ErrBareQuote       = stdcsv.ErrBareQuote
	ErrQuote           = stdcsv.ErrQuote
	ErrFieldCount      = stdcsv.ErrFieldCount
)

type ParseError = stdcsv.ParseError

// Reader wraps *encoding/csv.Reader with mandatory byte and record limits.
type Reader struct {
	inner      *stdcsv.Reader
	maxBytes   int64
	maxRecords int
	counted    *countingReader
	records    int
}

type countingReader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.remaining <= 0 {
		var probe [1]byte
		n, err := c.r.Read(probe[:])
		if n > 0 || err == nil {
			c.exceeded = true
			return 0, ErrInputTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.r.Read(p)
	c.remaining -= int64(n)
	return n, err
}

// NewReader returns a hardened CSV Reader with DefaultMaxBytes and DefaultMaxRecords.
func NewReader(r io.Reader) *Reader {
	rd, _ := NewReaderWithLimits(r, DefaultMaxBytes, DefaultMaxRecords)
	return rd
}

// NewReaderWithLimits returns a hardened CSV Reader with explicit byte and record caps.
func NewReaderWithLimits(r io.Reader, maxBytes int64, maxRecords int) (*Reader, error) {
	if maxBytes <= 0 || maxRecords <= 0 {
		return nil, errors.New("garden/encoding/csv: limits must be positive")
	}
	cr := &countingReader{r: r, remaining: maxBytes}
	return &Reader{
		inner:      stdcsv.NewReader(cr),
		maxBytes:   maxBytes,
		maxRecords: maxRecords,
		counted:    cr,
	}, nil
}

func (r *Reader) SetComma(c rune)          { r.inner.Comma = c }
func (r *Reader) SetComment(c rune)        { r.inner.Comment = c }
func (r *Reader) SetFieldsPerRecord(n int) { r.inner.FieldsPerRecord = n }
func (r *Reader) SetTrimLeadingSpace(b bool) {
	r.inner.TrimLeadingSpace = b
}

// Read reads one record while enforcing byte and record limits.
func (r *Reader) Read() ([]string, error) {
	rec, err := r.inner.Read()
	if err != nil {
		if r.counted.exceeded {
			return nil, ErrInputTooLarge
		}
		return nil, err
	}
	r.records++
	if r.records > r.maxRecords {
		return nil, fmt.Errorf("%w: exceeds %d records", ErrTooManyRecords, r.maxRecords)
	}
	return rec, nil
}

// ReadAll reads all remaining records while enforcing byte and record limits.
func (r *Reader) ReadAll() ([][]string, error) {
	var records [][]string
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			return records, nil
		}
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
}

// NeutralizeCell prefixes cells that could be interpreted as spreadsheet
// formulas ('=', '+', '-', '@', '\t', '\r') with a leading single quote.
func NeutralizeCell(cell string) string {
	if cell == "" {
		return cell
	}
	switch cell[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + cell
	default:
		return cell
	}
}

// Writer wraps *encoding/csv.Writer and neutralizes formula-injection prefixes
// on all written cells by default.
type Writer struct {
	inner                  *stdcsv.Writer
	disableNeutralization  bool
}

// NewWriter returns a hardened CSV Writer with formula neutralization enabled.
func NewWriter(w io.Writer) *Writer {
	return &Writer{inner: stdcsv.NewWriter(w)}
}

func (w *Writer) SetComma(c rune)   { w.inner.Comma = c }
func (w *Writer) SetUseCRLF(b bool) { w.inner.UseCRLF = b }

// DisableFormulaNeutralization opts out of formula prefix neutralization (e.g.
// for machine-to-machine CSV that will never be opened in a spreadsheet).
func (w *Writer) DisableFormulaNeutralization() {
	w.disableNeutralization = true
}

func (w *Writer) Write(record []string) error {
	if w.disableNeutralization {
		return w.inner.Write(record)
	}
	safe := make([]string, len(record))
	for i, cell := range record {
		safe[i] = NeutralizeCell(cell)
	}
	return w.inner.Write(safe)
}

func (w *Writer) WriteAll(records [][]string) error {
	for _, rec := range records {
		if err := w.Write(rec); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

func (w *Writer) Flush()       { w.inner.Flush() }
func (w *Writer) Error() error { return w.inner.Error() }
