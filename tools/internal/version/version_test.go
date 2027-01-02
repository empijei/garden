package version_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/empijei/garden/tools/internal/version"
)

func toolsRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestStringDefaultAndOverride(t *testing.T) {
	if got := version.String(); got == "" {
		t.Fatal("expected non-empty default version string")
	}
	prev := version.Override
	t.Cleanup(func() { version.Override = prev })

	version.Override = "v1.2.3-test"
	if got := version.String(); got != "v1.2.3-test" {
		t.Fatalf("version.String() = %q, want %q", got, "v1.2.3-test")
	}
}

func TestToolsVersionSubcommand(t *testing.T) {
	root := toolsRoot(t)
	tmp := t.TempDir()
	cmds := []struct {
		name string
		pkg  string
	}{
		{"gardenlint", "./gardenlint/cmd/gardenlint"},
		{"gardenmigrate", "./gardenmigrate/cmd/gardenmigrate"},
		{"gardenreview", "./gardenreview/cmd/gardenreview"},
		{"reporting-collector", "./reporting/cmd/reporting-collector"},
	}

	for _, tc := range cmds {
		t.Run(tc.name, func(t *testing.T) {
			// Default build.
			bin := filepath.Join(tmp, tc.name)
			build := exec.Command("go", "build", "-o", bin, tc.pkg)
			build.Dir = root
			build.Env = append(os.Environ(), "GOCACHE=/tmp/garden-gocache")
			if out, err := build.CombinedOutput(); err != nil {
				t.Fatalf("build %s failed (%v):\n%s", tc.name, err, out)
			}
			out, err := exec.Command(bin, "version").CombinedOutput()
			if err != nil {
				t.Fatalf("%s version failed (%v):\n%s", tc.name, err, out)
			}
			if got := strings.TrimSpace(string(out)); got == "" {
				t.Fatalf("%s version returned empty output", tc.name)
			}

			// Override via -ldflags.
			overrideBin := filepath.Join(tmp, tc.name+"-override")
			buildOverride := exec.Command("go", "build", "-ldflags", "-X github.com/empijei/garden/tools/internal/version.Override=v9.9.9", "-o", overrideBin, tc.pkg)
			buildOverride.Dir = root
			buildOverride.Env = append(os.Environ(), "GOCACHE=/tmp/garden-gocache")
			if out, err := buildOverride.CombinedOutput(); err != nil {
				t.Fatalf("build override %s failed (%v):\n%s", tc.name, err, out)
			}
			overrideOut, err := exec.Command(overrideBin, "version").CombinedOutput()
			if err != nil {
				t.Fatalf("%s-override version failed (%v):\n%s", tc.name, err, overrideOut)
			}
			if got := strings.TrimSpace(string(overrideOut)); got != "v9.9.9" {
				t.Fatalf("%s-override version = %q, want %q", tc.name, got, "v9.9.9")
			}
		})
	}
}
