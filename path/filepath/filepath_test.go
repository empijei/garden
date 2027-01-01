package filepath_test

import (
	"io/fs"
	"testing"

	gardenos "github.com/empijei/garden/os"
	"github.com/empijei/garden/path/filepath"
)

func TestSafeRelJoinAndWalkRoot(t *testing.T) {
	got, err := filepath.SafeRelJoin("sub", "file.txt")
	if err != nil || got != "sub/file.txt" {
		t.Fatalf("SafeRelJoin valid = %q, %v", got, err)
	}
	for _, elems := range [][]string{
		{},
		{""},
		{"/etc/passwd"},
		{"sub", "../..", "etc"},
		{"..\\evil"},
		{"a\x00b"},
		{"."},
	} {
		if _, err := filepath.SafeRelJoin(elems...); err == nil {
			t.Errorf("SafeRelJoin(%v) unexpectedly succeeded", elems)
		}
	}

	root, cleanup, err := gardenos.OpenTempRoot("garden-fp-*")
	if err != nil {
		t.Fatalf("OpenTempRoot: %v", err)
	}
	defer cleanup()
	if err := root.WriteFile("a.txt", []byte("ok"), 0); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	var seen []string
	if err := filepath.WalkRoot(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		seen = append(seen, p)
		return nil
	}); err != nil {
		t.Fatalf("WalkRoot: %v", err)
	}
	if len(seen) != 2 {
		t.Fatalf("WalkRoot saw %v, expected [. a.txt]", seen)
	}
}
