package csv_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/empijei/garden/encoding/csv"
)

func TestCSVFormulaNeutralizationAndLimits(t *testing.T) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.WriteAll([][]string{
		{"name", "formula", "plus", "minus", "at"},
		{"alice", "=CMD|' /C calc'!A0", "+1+1", "-2+3", "@SUM(A1:A2)"},
	}); err != nil {
		t.Fatalf("WriteAll: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"'=CMD", "'+1+1", "'-2+3", "'@SUM"} {
		if !strings.Contains(out, want) {
			t.Errorf("CSV output missing neutralized cell %q:\n%s", want, out)
		}
	}

	// Reader byte cap.
	rd, err := csv.NewReaderWithLimits(strings.NewReader("a,b\n1,2\n3,4\n5,6\n"), 8, 100)
	if err != nil {
		t.Fatalf("NewReaderWithLimits: %v", err)
	}
	if _, err := rd.ReadAll(); !errors.Is(err, csv.ErrInputTooLarge) {
		t.Fatalf("expected ErrInputTooLarge, got %v", err)
	}

	// Reader record cap.
	rdRec, err := csv.NewReaderWithLimits(strings.NewReader("a\nb\nc\n"), 1024, 2)
	if err != nil {
		t.Fatalf("NewReaderWithLimits records: %v", err)
	}
	if _, err := rdRec.ReadAll(); !errors.Is(err, csv.ErrTooManyRecords) {
		t.Fatalf("expected ErrTooManyRecords, got %v", err)
	}
}

func FuzzCSVReader(f *testing.F) {
	f.Add("a,b\n1,2\n")
	f.Add("\"=1+1\",\"+2\"\n")
	f.Fuzz(func(t *testing.T, input string) {
		rd, err := csv.NewReaderWithLimits(strings.NewReader(input), 2048, 50)
		if err != nil {
			return
		}
		recs, _ := rd.ReadAll()
		if len(recs) > 50 {
			t.Fatalf("read %d records, exceeding cap 50", len(recs))
		}
	})
}
