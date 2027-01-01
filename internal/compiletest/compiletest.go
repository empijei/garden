// Package compiletest verifies compile-time guarantees (both positive and
// negative compilation cases) against the real Go compiler.
package compiletest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const defaultSandboxGOCACHE = "/tmp/garden-gocache"

// NegativeCase describes a Go source snippet that must fail to compile.
type NegativeCase struct {
	Name          string
	Src           string
	WantErrSubstr string
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller(0) failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func newWorkspace(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	root := repoRoot(t)
	gomod := fmt.Sprintf("module negtest\n\ngo 1.25.0\n\nrequire github.com/empijei/garden v0.0.0\n\nreplace github.com/empijei/garden => %s\n", root)
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(gomod), 0o600); err != nil {
		t.Fatalf("write temp go.mod: %v", err)
	}
	return dir
}

func goBuild(t *testing.T, dir, pkg string) (string, error) {
	t.Helper()
	cmd := exec.Command("go", "build", pkg)
	cmd.Dir = dir
	env := os.Environ()
	if os.Getenv("GOCACHE") == "" {
		env = append(env, "GOCACHE="+defaultSandboxGOCACHE)
	}
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func writePkg(t *testing.T, dir, pkgName, src string) {
	t.Helper()
	pkgDir := filepath.Join(dir, pkgName)
	if err := os.MkdirAll(pkgDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", pkgDir, err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatalf("write %s/main.go: %v", pkgName, err)
	}
}

// MustCompile verifies that src compiles cleanly against github.com/empijei/garden.
func MustCompile(t *testing.T, src string) {
	t.Helper()
	dir := newWorkspace(t)
	writePkg(t, dir, "pos", src)
	if out, err := goBuild(t, dir, "./pos"); err != nil {
		t.Fatalf("expected code to compile, but failed (%v):\n%s\nSource:\n%s", err, out, src)
	}
}

// MustFailCompile verifies that src fails to compile and that compiler output
// contains wantErrSubstr (if non-empty).
func MustFailCompile(t *testing.T, src, wantErrSubstr string) {
	t.Helper()
	RunNegativeCases(t, []NegativeCase{{
		Name:          "case",
		Src:           src,
		WantErrSubstr: wantErrSubstr,
	}})
}

// RunNegativeCases compiles each case in its own subpackage of a shared temp
// module and asserts that every case fails to compile.
func RunNegativeCases(t *testing.T, cases []NegativeCase) {
	t.Helper()
	dir := newWorkspace(t)
	for i, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			pkgName := fmt.Sprintf("c%d", i)
			writePkg(t, dir, pkgName, tc.Src)
			out, err := goBuild(t, dir, "./"+pkgName)
			if err == nil {
				t.Fatalf("expected compile error for %s, but code compiled cleanly!\nSource:\n%s", tc.Name, tc.Src)
			}
			if tc.WantErrSubstr != "" && !strings.Contains(out, tc.WantErrSubstr) {
				t.Fatalf("compile error for %s did not contain %q\nOutput:\n%s\nSource:\n%s", tc.Name, tc.WantErrSubstr, out, tc.Src)
			}
		})
	}
}
