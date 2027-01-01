// Package exec provides a hardened replacement for os/exec requiring
// context.Context, compile-time TrustedCommand names, safe minimal child
// environments, and a default WaitDelay.
package exec

import (
	"context"
	"fmt"
	"io"
	stdos "os"
	osexec "os/exec"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/empijei/garden/internal/raw"
	gardenos "github.com/empijei/garden/os"
)

// DefaultWaitDelay bounds how long Wait waits for I/O pipes after exit.
const DefaultWaitDelay = 5 * time.Second

type stringConstant string

// TrustedCommand represents an executable path or name originating from a
// compile-time constant or an explicitly audited escape hatch.
type TrustedCommand struct {
	name string
}

func init() {
	raw.TrustedCommand = func(s string) any { return TrustedCommand{name: s} }
}

// NewCommand constructs a TrustedCommand from a compile-time string constant.
func NewCommand(name stringConstant) TrustedCommand {
	return TrustedCommand{name: string(name)}
}

// String returns the command name.
func (c TrustedCommand) String() string { return c.name }

// Safe stdlib re-exports. Context-free Command and dynamic LookPath are omitted.
type (
	Error     = osexec.Error
	ExitError = osexec.ExitError
)

var (
	ErrDot       = osexec.ErrDot
	ErrNotFound  = osexec.ErrNotFound
	ErrWaitDelay = osexec.ErrWaitDelay
)

var dangerousExactEnvKeys = map[string]bool{
	"BASH_ENV":          true,
	"ENV":               true,
	"IFS":               true,
	"GCONV_PATH":        true,
	"HOSTALIASES":       true,
	"NODE_OPTIONS":      true,
	"PYTHONPATH":        true,
	"PYTHONINSPECT":     true,
	"PYTHONSTARTUP":     true,
	"PYTHONHOME":        true,
	"PERL5OPT":          true,
	"PERL5LIB":          true,
	"RUBYOPT":           true,
	"RUBYLIB":           true,
	"JAVA_TOOL_OPTIONS": true,
	"_JAVA_OPTIONS":     true,
	"GIT_SSH_COMMAND":   true,
	"GIT_PROXY_COMMAND": true,
	"ZDOTDIR":           true,
}

func isDangerousEnvKey(k string) bool {
	up := strings.ToUpper(k)
	if strings.HasPrefix(up, "LD_") || strings.HasPrefix(up, "DYLD_") {
		return true
	}
	return dangerousExactEnvKeys[up]
}

// Cmd wraps *os/exec.Cmd with safe defaults and without promoting mutable Env.
type Cmd struct {
	inner *osexec.Cmd
}

func defaultSafeEnv() []string {
	switch runtime.GOOS {
	case "windows":
		sysRoot := stdos.Getenv("SystemRoot")
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		return []string{"PATH=" + sysRoot + `\System32`}
	case "darwin":
		return []string{"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "LC_ALL=C"}
	default:
		return []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LC_ALL=C"}
	}
}

// CommandContext creates a hardened Cmd bound to ctx. The child process starts
// with a minimal platform-appropriate environment instead of inheriting
// os.Environ().
func CommandContext(ctx context.Context, cmd TrustedCommand, args ...string) *Cmd {
	if ctx == nil {
		panic("garden/os/exec: nil context")
	}
	c := osexec.CommandContext(ctx, cmd.name, args...)
	c.Env = defaultSafeEnv()
	c.WaitDelay = DefaultWaitDelay
	return &Cmd{inner: c}
}

// SetEnv replaces the child environment with vars after rejecting malformed
// keys and loader/shell injection variables (LD_*, DYLD_*, BASH_ENV, etc.).
func (c *Cmd) SetEnv(vars map[string]string) error {
	keys := make([]string, 0, len(vars))
	for k := range vars {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("garden/os/exec: invalid environment key %q", k)
		}
		if isDangerousEnvKey(k) {
			return fmt.Errorf("garden/os/exec: forbidden environment variable %q", k)
		}
		if strings.ContainsRune(vars[k], '\x00') {
			return fmt.Errorf("garden/os/exec: NUL byte in environment value for %q", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+vars[k])
	}
	c.inner.Env = env
	return nil
}

func (c *Cmd) SetDir(dir gardenos.TrustedPath) { c.inner.Dir = dir.String() }
func (c *Cmd) SetStdin(r io.Reader)            { c.inner.Stdin = r }
func (c *Cmd) SetStdout(w io.Writer)           { c.inner.Stdout = w }
func (c *Cmd) SetStderr(w io.Writer)           { c.inner.Stderr = w }
func (c *Cmd) StdinPipe() (io.WriteCloser, error) { return c.inner.StdinPipe() }
func (c *Cmd) StdoutPipe() (io.ReadCloser, error) { return c.inner.StdoutPipe() }
func (c *Cmd) StderrPipe() (io.ReadCloser, error) { return c.inner.StderrPipe() }
func (c *Cmd) SetWaitDelay(d time.Duration) { c.inner.WaitDelay = d }
func (c *Cmd) SetCancel(fn func() error)    { c.inner.Cancel = fn }
func (c *Cmd) ProcessState() *gardenos.ProcessState {
	return c.inner.ProcessState
}
func (c *Cmd) Run() error                      { return c.inner.Run() }
func (c *Cmd) Start() error                    { return c.inner.Start() }
func (c *Cmd) Wait() error                     { return c.inner.Wait() }
func (c *Cmd) Output() ([]byte, error)         { return c.inner.Output() }
func (c *Cmd) CombinedOutput() ([]byte, error) { return c.inner.CombinedOutput() }
