package exec_test

import (
	"context"
	"strings"
	"testing"

	"github.com/empijei/garden/internal/compiletest"
	"github.com/empijei/garden/os/exec"
	"github.com/empijei/garden/os/exec/legacyconversions"
	"github.com/empijei/garden/os/exec/uncheckedconversions"
)

func TestSafeExecutionAndEnvIsolation(t *testing.T) {
	t.Setenv("GARDEN_PARENT_SECRET", "top-secret-value")

	ctx := context.Background()
	payload := "hello; echo PWNED"
	out, err := exec.CommandContext(ctx, exec.NewCommand("/bin/echo"), payload).Output()
	if err != nil {
		t.Fatalf("echo failed: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != payload {
		t.Fatalf("echo output = %q, want literal %q", got, payload)
	}

	envOut, err := exec.CommandContext(ctx, exec.NewCommand("/usr/bin/env")).Output()
	if err != nil {
		t.Fatalf("env failed: %v", err)
	}
	if strings.Contains(string(envOut), "GARDEN_PARENT_SECRET") {
		t.Fatalf("parent secret leaked into child environment: %s", envOut)
	}

	cmd := exec.CommandContext(ctx, exec.NewCommand("/usr/bin/env"))
	for _, badKey := range []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "BAD=KEY"} {
		if err := cmd.SetEnv(map[string]string{badKey: "1"}); err == nil {
			t.Errorf("SetEnv accepted forbidden key %q", badKey)
		}
	}
	if err := cmd.SetEnv(map[string]string{"APP_MODE": "test"}); err != nil {
		t.Fatalf("SetEnv valid failed: %v", err)
	}
	customOut, err := cmd.Output()
	if err != nil {
		t.Fatalf("env with custom vars failed: %v", err)
	}
	if !strings.Contains(string(customOut), "APP_MODE=test") {
		t.Fatalf("expected APP_MODE=test in %q", customOut)
	}

	_ = uncheckedconversions.TrustedCommandFromStringKnownToSatisfyTypeContract("/bin/echo")
	_ = legacyconversions.RiskilyAssumeTrustedCommand("/bin/echo")
}

func TestCompileTimeSafety(t *testing.T) {
	compiletest.RunNegativeCases(t, []compiletest.NegativeCase{
		{
			Name: "runtime_string_NewCommand",
			Src: `package p
import "github.com/empijei/garden/os/exec"
func bad(s string) exec.TrustedCommand { return exec.NewCommand(s) }
`,
		},
		{
			Name: "context_free_Command_removed",
			Src: `package p
import "github.com/empijei/garden/os/exec"
func bad() { _ = exec.Command(exec.NewCommand("echo")) }
`,
		},
		{
			Name: "struct_literal_forgery",
			Src: `package p
import "github.com/empijei/garden/os/exec"
func bad() exec.TrustedCommand { return exec.TrustedCommand{name: "/bin/sh"} }
`,
		},
	})
}
