package compress_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/empijei/garden/compress/flate"
	"github.com/empijei/garden/compress/zlib"
)

func TestZlibRoundTripAndBombCap(t *testing.T) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	payload := bytes.Repeat([]byte("A"), 4096)
	if _, err := zw.Write(payload); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}

	// Within limit succeeds.
	zr, err := zlib.NewReaderWithLimit(bytes.NewReader(buf.Bytes()), 8192)
	if err != nil {
		t.Fatalf("NewReaderWithLimit: %v", err)
	}
	got, err := io.ReadAll(zr)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("zlib read = %d bytes, %v", len(got), err)
	}
	_ = zr.Close()

	// Exceeding limit fails with ErrDecompressionLimitExceeded.
	zrSmall, err := zlib.NewReaderWithLimit(bytes.NewReader(buf.Bytes()), 1024)
	if err != nil {
		t.Fatalf("NewReaderWithLimit small: %v", err)
	}
	defer zrSmall.Close()
	if _, err := io.ReadAll(zrSmall); !errors.Is(err, zlib.ErrDecompressionLimitExceeded) {
		t.Fatalf("expected ErrDecompressionLimitExceeded, got %v", err)
	}
}

func TestFlateRoundTripAndBombCap(t *testing.T) {
	var buf bytes.Buffer
	fw, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		t.Fatalf("flate.NewWriter: %v", err)
	}
	payload := bytes.Repeat([]byte("B"), 4096)
	if _, err := fw.Write(payload); err != nil {
		t.Fatalf("flate write: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("flate close: %v", err)
	}

	fr, err := flate.NewReaderWithLimit(bytes.NewReader(buf.Bytes()), 8192)
	if err != nil {
		t.Fatalf("NewReaderWithLimit: %v", err)
	}
	got, err := io.ReadAll(fr)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("flate read = %d bytes, %v", len(got), err)
	}
	_ = fr.Close()

	frSmall, err := flate.NewReaderWithLimit(bytes.NewReader(buf.Bytes()), 512)
	if err != nil {
		t.Fatalf("NewReaderWithLimit small: %v", err)
	}
	defer frSmall.Close()
	if _, err := io.ReadAll(frSmall); !errors.Is(err, flate.ErrDecompressionLimitExceeded) {
		t.Fatalf("expected ErrDecompressionLimitExceeded, got %v", err)
	}
}

func FuzzZlibDecompress(f *testing.F) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	_, _ = zw.Write([]byte("hello world"))
	_ = zw.Close()
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		zr, err := zlib.NewReaderWithLimit(bytes.NewReader(data), 1024)
		if err != nil {
			return
		}
		defer zr.Close()
		out, _ := io.ReadAll(zr)
		if len(out) > 1024 {
			t.Fatalf("decompressed %d bytes, exceeding 1024 cap", len(out))
		}
	})
}
