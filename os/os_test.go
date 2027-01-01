package os_test

import (
	stdlibos "os"
	"path/filepath"
	"testing"

	"github.com/empijei/garden/internal/compiletest"
	"github.com/empijei/garden/os"
	"github.com/empijei/garden/os/legacyconversions"
	"github.com/empijei/garden/os/uncheckedconversions"
)

func TestRootConfinementAndPermissions(t *testing.T) {
	root, cleanup, err := os.OpenTempRoot("garden-os-*")
	if err != nil {
		t.Fatalf("OpenTempRoot: %v", err)
	}
	defer func() {
		if err := cleanup(); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	}()

	// Write with default mode 0 -> 0600.
	if err := root.WriteFile("hello.txt", []byte("safe"), 0); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	info, err := root.Stat("hello.txt")
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		t.Fatalf("expected restrictive default perm, got %#o", perm)
	}

	// Reject world-writable and setuid modes.
	if err := root.WriteFile("bad.txt", []byte("x"), 0o666); err == nil {
		t.Fatal("expected world-writable WriteFile to fail")
	}
	if err := root.WriteFile("suid.txt", []byte("x"), 0o600|os.ModeSetuid); err == nil {
		t.Fatal("expected setuid WriteFile to fail")
	}
	if err := root.Mkdir("bad-dir", 0o777); err == nil {
		t.Fatal("expected world-writable Mkdir to fail")
	}

	// Traversal escape blocked.
	if _, err := root.ReadFile("../../etc/passwd"); err == nil {
		t.Fatal("expected traversal ReadFile to fail")
	}

	// Symlink escape blocked.
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := stdlibos.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	linkPath := filepath.Join(root.Name(), "escape")
	if err := stdlibos.Symlink(outside, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := root.ReadFile("escape"); err == nil {
		t.Fatal("expected symlink escape ReadFile to fail")
	}

	// Escape hatches work.
	p1 := uncheckedconversions.TrustedPathFromStringKnownToSatisfyTypeContract(outside)
	p2 := legacyconversions.RiskilyAssumeTrustedPath(outside)
	if _, err := os.ReadFile(p1); err != nil {
		t.Fatalf("ReadFile(unchecked): %v", err)
	}
	if _, err := os.ReadFile(p2); err != nil {
		t.Fatalf("ReadFile(legacy): %v", err)
	}
}

func TestSetenvHardening(t *testing.T) {
	if err := os.Setenv("GARDEN_TEST_ENV", os.EnvValueFromConstant("ok")); err != nil {
		t.Fatalf("Setenv valid: %v", err)
	}
	if got := os.Getenv("GARDEN_TEST_ENV"); got != "ok" {
		t.Fatalf("Getenv = %q, want ok", got)
	}
	if err := os.Unsetenv("GARDEN_TEST_ENV"); err != nil {
		t.Fatalf("Unsetenv: %v", err)
	}

	if err := os.Setenv("LD_PRELOAD", os.EnvValueFromConstant("/tmp/evil.so")); err == nil {
		t.Fatal("expected LD_PRELOAD to be rejected")
	}
	if err := os.Setenv("DYLD_INSERT_LIBRARIES", os.EnvValueFromConstant("/tmp/evil.dylib")); err == nil {
		t.Fatal("expected DYLD_INSERT_LIBRARIES to be rejected")
	}
	if err := os.Setenv("BASH_ENV", os.EnvValueFromConstant("/tmp/evil.sh")); err == nil {
		t.Fatal("expected BASH_ENV to be rejected")
	}
	if err := os.Setenv("BAD=KEY", os.EnvValueFromConstant("val")); err == nil {
		t.Fatal("expected key containing '=' to be rejected")
	}
	if err := os.Setenv("GARDEN_NUL", legacyconversions.RiskilyAssumeTrustedEnvValue("a\x00b")); err == nil {
		t.Fatal("expected NUL byte in value to be rejected")
	}
	_ = uncheckedconversions.TrustedEnvValueFromStringKnownToSatisfyTypeContract("audited")
}

func TestCompileTimeSafety(t *testing.T) {
	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "raw_string_Open",
			Src: `package p
import "github.com/empijei/garden/os"
func bad(s string) { _, _ = os.Open(s) }
`,
		},
		{
			Name: "raw_string_ReadFile",
			Src: `package p
import "github.com/empijei/garden/os"
func bad(s string) { _, _ = os.ReadFile(s) }
`,
		},
		{
			Name: "raw_string_OpenRoot",
			Src: `package p
import "github.com/empijei/garden/os"
func bad(s string) { _, _ = os.OpenRoot(s) }
`,
		},
		{
			Name: "struct_literal_forgery",
			Src: `package p
import "github.com/empijei/garden/os"
func bad() os.TrustedPath { return os.TrustedPath{s: "/etc/passwd"} }
`,
		},
		{
			Name: "raw_string_Setenv_key",
			Src: `package p
import "github.com/empijei/garden/os"
func bad(k string) { _ = os.Setenv(k, os.EnvValueFromConstant("v")) }
`,
		},
		{
			Name: "raw_string_Setenv_value",
			Src: `package p
import "github.com/empijei/garden/os"
func bad(v string) { _ = os.Setenv("FOO", v) }
`,
		},
		{
			Name: "env_value_struct_literal_forgery",
			Src: `package p
import "github.com/empijei/garden/os"
func bad() os.TrustedEnvValue { return os.TrustedEnvValue{s: "x"} }
`,
		},
	})
}
