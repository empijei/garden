package multipart_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/empijei/garden/mime/multipart"
)

func buildMultipart(t *testing.T, parts int, payloadSize int) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	data := bytes.Repeat([]byte("z"), payloadSize)
	for i := 0; i < parts; i++ {
		fw, err := w.CreateFormField("f")
		if err != nil {
			t.Fatalf("CreateFormField: %v", err)
		}
		_, _ = fw.Write(data)
	}
	_ = w.Close()
	return buf.Bytes(), w.Boundary()
}

func TestMultipartEnforcesPartAndByteCaps(t *testing.T) {
	body, boundary := buildMultipart(t, 5, 32)

	// Part limit enforced on NextPart.
	rd, err := multipart.NewReaderWithLimits(bytes.NewReader(body), boundary, 64<<10, 3)
	if err != nil {
		t.Fatalf("NewReaderWithLimits: %v", err)
	}
	var partErr error
	for {
		p, err := rd.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			partErr = err
			break
		}
		_, _ = io.ReadAll(p)
	}
	if !errors.Is(partErr, multipart.ErrTooManyParts) {
		t.Fatalf("expected ErrTooManyParts, got %v", partErr)
	}

	// Byte limit enforced on ReadForm.
	rdBytes, err := multipart.NewReaderWithLimits(bytes.NewReader(body), boundary, 64, 100)
	if err != nil {
		t.Fatalf("NewReaderWithLimits bytes: %v", err)
	}
	if _, err := rdBytes.ReadForm(1024); !errors.Is(err, multipart.ErrStreamTooLarge) {
		t.Fatalf("expected ErrStreamTooLarge, got %v", err)
	}

	// Valid ReadForm succeeds.
	rdOK, err := multipart.NewReaderWithLimits(bytes.NewReader(body), boundary, 64<<10, 10)
	if err != nil {
		t.Fatalf("NewReaderWithLimits ok: %v", err)
	}
	form, err := rdOK.ReadForm(4096)
	if err != nil {
		t.Fatalf("ReadForm valid failed: %v", err)
	}
	defer form.RemoveAll()
	if len(form.Value["f"]) != 5 {
		t.Fatalf("got %d form values, want 5", len(form.Value["f"]))
	}
}

func FuzzMultipartReader(f *testing.F) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fw, _ := w.CreateFormField("a")
	_, _ = fw.Write([]byte("hello"))
	_ = w.Close()
	f.Add(buf.Bytes(), w.Boundary())
	f.Fuzz(func(t *testing.T, data []byte, boundary string) {
		if boundary == "" {
			return
		}
		rd, err := multipart.NewReaderWithLimits(bytes.NewReader(data), boundary, 4096, 10)
		if err != nil {
			return
		}
		form, err := rd.ReadForm(2048)
		if err == nil && form != nil {
			_ = form.RemoveAll()
		}
	})
}
