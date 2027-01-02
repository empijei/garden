package phase3_test

import (
	stdtar "archive/tar"
	stdzip "archive/zip"
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/empijei/garden/archive/tar"
	"github.com/empijei/garden/archive/zip"
	"github.com/empijei/garden/compress/gzip"
	"github.com/empijei/garden/encoding/json"
	"github.com/empijei/garden/encoding/xml"
	gardenos "github.com/empijei/garden/os"
)

func TestGzipBombBlocked(t *testing.T) {
	var compressed bytes.Buffer
	gw := gzip.NewWriter(&compressed)
	_, _ = gw.Write(bytes.Repeat([]byte("A"), 2<<20))
	_ = gw.Close()

	gr, err := gzip.NewReaderWithLimit(&compressed, 1<<20)
	if err != nil {
		t.Fatalf("NewReaderWithLimit: %v", err)
	}
	defer gr.Close()

	buf := make([]byte, 32<<10)
	var total int
	for {
		n, err := gr.Read(buf)
		total += n
		if errors.Is(err, gzip.ErrDecompressionLimitExceeded) {
			return
		}
		if err != nil {
			t.Fatalf("expected ErrDecompressionLimitExceeded, got %v after %d bytes", err, total)
		}
	}
}

func makeZip(t *testing.T, fn func(*stdzip.Writer)) *stdzip.Reader {
	t.Helper()
	var buf bytes.Buffer
	zw := stdzip.NewWriter(&buf)
	fn(zw)
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	zr, err := stdzip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("zip open: %v", err)
	}
	return zr
}

func TestZipSlipSymlinkAndBomb(t *testing.T) {
	root, cleanup, err := gardenos.OpenTempRoot("garden-zip-*")
	if err != nil {
		t.Fatalf("OpenTempRoot: %v", err)
	}
	defer cleanup()

	// Valid entry.
	good := makeZip(t, func(zw *stdzip.Writer) {
		w, _ := zw.Create("sub/ok.txt")
		_, _ = w.Write([]byte("hello"))
	})
	if err := zip.ExtractToRoot(good, root, zip.Limits{}); err != nil {
		t.Fatalf("valid zip extract: %v", err)
	}

	// Zip Slip.
	slip := makeZip(t, func(zw *stdzip.Writer) {
		w, _ := zw.Create("../../evil.txt")
		_, _ = w.Write([]byte("boom"))
	})
	if err := zip.ExtractToRoot(slip, root, zip.Limits{}); err == nil {
		t.Fatal("expected Zip Slip to be rejected")
	}

	// Symlink entry.
	sym := makeZip(t, func(zw *stdzip.Writer) {
		h := &stdzip.FileHeader{Name: "link"}
		h.SetMode(0o777 | gardenos.ModeSymlink)
		w, _ := zw.CreateHeader(h)
		_, _ = w.Write([]byte("/etc/passwd"))
	})
	if err := zip.ExtractToRoot(sym, root, zip.Limits{}); err == nil {
		t.Fatal("expected zip symlink to be rejected")
	}

	// Lying zip bomb (exceeds MaxSingleFileBytes).
	bomb := makeZip(t, func(zw *stdzip.Writer) {
		w, _ := zw.Create("big.txt")
		_, _ = w.Write(bytes.Repeat([]byte("Z"), 4096))
	})
	if err := zip.ExtractToRoot(bomb, root, zip.Limits{MaxSingleFileBytes: 1024}); err == nil {
		t.Fatal("expected zip bomb to be rejected")
	}
}

func TestTarTraversalAndSymlink(t *testing.T) {
	root, cleanup, err := gardenos.OpenTempRoot("garden-tar-*")
	if err != nil {
		t.Fatalf("OpenTempRoot: %v", err)
	}
	defer cleanup()

	var buf bytes.Buffer
	tw := stdtar.NewWriter(&buf)
	_ = tw.WriteHeader(&stdtar.Header{Name: "../escape.txt", Mode: 0o600, Size: 2, Typeflag: stdtar.TypeReg})
	_, _ = tw.Write([]byte("no"))
	_ = tw.Close()
	if err := tar.ExtractToRoot(tar.NewReader(&buf), root, tar.Limits{}); err == nil {
		t.Fatal("expected tar traversal to be rejected")
	}

	buf.Reset()
	tw = stdtar.NewWriter(&buf)
	_ = tw.WriteHeader(&stdtar.Header{Name: "sym", Linkname: "/etc/passwd", Typeflag: stdtar.TypeSymlink})
	_ = tw.Close()
	if err := tar.ExtractToRoot(tar.NewReader(&buf), root, tar.Limits{}); err == nil {
		t.Fatal("expected tar symlink to be rejected")
	}
}

func TestJSONAndXMLHardening(t *testing.T) {
	var target struct{ A int }
	if err := json.Unmarshal([]byte(`{"A":1,"Extra":2}`), &target); err == nil {
		t.Fatal("expected unknown JSON field to be rejected")
	}
	if err := json.Unmarshal([]byte(`{"A":1} {"A":2}`), &target); err == nil {
		t.Fatal("expected trailing JSON token to be rejected")
	}
	if err := json.UnmarshalLenient([]byte(`{"A":1}`), 4, false, &target); !errors.Is(err, json.ErrInputTooLarge) {
		t.Fatalf("expected ErrInputTooLarge, got %v", err)
	}
	if err := json.Unmarshal([]byte(`{"A":42}`), &target); err != nil || target.A != 42 {
		t.Fatalf("valid JSON unmarshal failed: %+v, %v", target, err)
	}
	if err := json.UnmarshalAllowUnknown([]byte(`{"A":7,"Extra":9}`), &target); err != nil || target.A != 7 {
		t.Fatalf("UnmarshalAllowUnknown failed: %+v, %v", target, err)
	}
	// Streaming decoder enforces byte limits without buffering everything upfront.
	dec, err := json.NewDecoderWithLimit(strings.NewReader(`{"A":1} {"A":2}`), 64)
	if err != nil {
		t.Fatalf("NewDecoderWithLimit: %v", err)
	}
	if err := dec.Decode(&target); err != nil || target.A != 1 {
		t.Fatalf("stream decode 1 = %+v, %v", target, err)
	}
	if err := dec.Decode(&target); err != nil || target.A != 2 {
		t.Fatalf("stream decode 2 = %+v, %v", target, err)
	}
	smallDec, err := json.NewDecoderWithLimit(strings.NewReader(`{"A":1234567890}`), 8)
	if err != nil {
		t.Fatalf("NewDecoderWithLimit small: %v", err)
	}
	if err := smallDec.Decode(&target); !errors.Is(err, json.ErrInputTooLarge) {
		t.Fatalf("expected streaming ErrInputTooLarge, got %v", err)
	}
	// Single-return-value json.NewDecoder matches stdlib ergonomics.
	if err := json.NewDecoder(strings.NewReader(`{"A":99}`)).Decode(&target); err != nil || target.A != 99 {
		t.Fatalf("json.NewDecoder valid failed: %+v, %v", target, err)
	}
	if err := json.NewDecoder(strings.NewReader(`{"A":1,"Extra":2}`)).Decode(&target); err == nil {
		t.Fatal("expected json.NewDecoder to reject unknown fields")
	}
	if err := json.NewDecoder(nil).Decode(&target); err == nil {
		t.Fatal("expected json.NewDecoder(nil).Decode to fail")
	}

	var doc struct{ Body string }
	billionLaughs := `<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><doc>&lol;</doc>`
	if err := xml.Unmarshal([]byte(billionLaughs), &doc); !errors.Is(err, xml.ErrDirectiveBlocked) {
		t.Fatalf("expected ErrDirectiveBlocked, got %v", err)
	}
	// Single-return-value xml.NewDecoder defers validation errors to Decode/Token.
	if err := xml.NewDecoder(strings.NewReader(`<doc><Body>ok</Body></doc>`)).Decode(&doc); err != nil || doc.Body != "ok" {
		t.Fatalf("xml.NewDecoder valid failed: %+v, %v", doc, err)
	}
	if err := xml.NewDecoder(strings.NewReader(billionLaughs)).Decode(&doc); !errors.Is(err, xml.ErrDirectiveBlocked) {
		t.Fatalf("expected xml.NewDecoder ErrDirectiveBlocked, got %v", err)
	}
	if err := xml.NewDecoder(nil).Decode(&doc); err == nil {
		t.Fatal("expected xml.NewDecoder(nil).Decode to fail")
	}
	tokDec := xml.NewDecoder(strings.NewReader(`<doc/>`))
	if tok, err := tokDec.Token(); err != nil || tok == nil {
		t.Fatalf("xml.NewDecoder.Token = %v, %v", tok, err)
	}
	// Literal "<!DOCTYPE" inside CDATA or text must not trigger a false positive.
	literalDoc := `<doc><Body><![CDATA[example <!DOCTYPE html> snippet]]></Body></doc>`
	if err := xml.Unmarshal([]byte(literalDoc), &doc); err != nil {
		t.Fatalf("expected literal CDATA DOCTYPE text to be allowed, got %v", err)
	}
	if !strings.Contains(doc.Body, "<!DOCTYPE html>") {
		t.Fatalf("unexpected XML body: %q", doc.Body)
	}
	deep := strings.Repeat("<a>", 200) + "x" + strings.Repeat("</a>", 200)
	if err := xml.UnmarshalWithLimits([]byte(deep), 1<<20, 50, &doc); !errors.Is(err, xml.ErrMaxDepthExceeded) {
		t.Fatalf("expected ErrMaxDepthExceeded, got %v", err)
	}
	if err := xml.NewDecoder(strings.NewReader(deep)).Decode(&doc); !errors.Is(err, xml.ErrMaxDepthExceeded) {
		t.Fatalf("expected xml.NewDecoder ErrMaxDepthExceeded, got %v", err)
	}
}
