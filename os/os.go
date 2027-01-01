// Package os provides a hardened replacement for os built around os.Root
// confinement, compile-time TrustedPath constants, and restrictive default modes.
package os

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	stdlibos "os"
	"strings"

	"github.com/empijei/garden/internal/raw"
)

type stringConstant string

// TrustedPath represents a filesystem path originating from a compile-time
// constant (or an explicitly audited escape hatch). It cannot be forged from a
// runtime string.
type TrustedPath struct {
	s string
}

func init() {
	raw.TrustedPath = func(s string) any { return TrustedPath{s: s} }
	raw.TrustedEnvValue = func(s string) any { return TrustedEnvValue{s: s} }
}

// TrustedEnvValue represents an environment variable value originating from a
// compile-time constant or an explicitly audited escape hatch.
type TrustedEnvValue struct {
	s string
}

// String returns the underlying environment variable value.
func (v TrustedEnvValue) String() string { return v.s }

// EnvValueFromConstant constructs a TrustedEnvValue from a compile-time string literal.
func EnvValueFromConstant(v stringConstant) TrustedEnvValue {
	return TrustedEnvValue{s: string(v)}
}

// String returns the underlying path string.
func (p TrustedPath) String() string { return p.s }

// PathFromConstant constructs a TrustedPath from a compile-time string literal.
func PathFromConstant(p stringConstant) TrustedPath {
	return TrustedPath{s: string(p)}
}

// Safe stdlib re-exports. Raw-string Open/Create/OpenFile/ReadFile/WriteFile/
// Remove/RemoveAll/Chmod are intentionally omitted.
type (
	File         = stdlibos.File
	FileInfo     = stdlibos.FileInfo
	FileMode     = stdlibos.FileMode
	DirEntry     = stdlibos.DirEntry
	PathError    = stdlibos.PathError
	ProcessState = stdlibos.ProcessState
	Signal       = stdlibos.Signal
)

const (
	O_RDONLY = stdlibos.O_RDONLY
	O_WRONLY = stdlibos.O_WRONLY
	O_RDWR   = stdlibos.O_RDWR
	O_APPEND = stdlibos.O_APPEND
	O_CREATE = stdlibos.O_CREATE
	O_EXCL   = stdlibos.O_EXCL
	O_SYNC   = stdlibos.O_SYNC
	O_TRUNC  = stdlibos.O_TRUNC

	ModeDir        = stdlibos.ModeDir
	ModeAppend     = stdlibos.ModeAppend
	ModeExclusive  = stdlibos.ModeExclusive
	ModeTemporary  = stdlibos.ModeTemporary
	ModeSymlink    = stdlibos.ModeSymlink
	ModeDevice     = stdlibos.ModeDevice
	ModeNamedPipe  = stdlibos.ModeNamedPipe
	ModeSocket     = stdlibos.ModeSocket
	ModeSetuid     = stdlibos.ModeSetuid
	ModeSetgid     = stdlibos.ModeSetgid
	ModeCharDevice = stdlibos.ModeCharDevice
	ModeSticky     = stdlibos.ModeSticky
	ModeIrregular  = stdlibos.ModeIrregular
	ModeType       = stdlibos.ModeType
	ModePerm       = stdlibos.ModePerm

	DefaultFilePerm FileMode = 0o600
	DefaultDirPerm  FileMode = 0o700
)

var (
	Stdin  = stdlibos.Stdin
	Stdout = stdlibos.Stdout
	Stderr = stdlibos.Stderr
	Args   = stdlibos.Args

	Interrupt = stdlibos.Interrupt
	Kill      = stdlibos.Kill

	ErrInvalid    = stdlibos.ErrInvalid
	ErrPermission = stdlibos.ErrPermission
	ErrExist      = stdlibos.ErrExist
	ErrNotExist   = stdlibos.ErrNotExist
	ErrClosed     = stdlibos.ErrClosed
	ErrNoDeadline = stdlibos.ErrNoDeadline

	Getenv        = stdlibos.Getenv
	LookupEnv     = stdlibos.LookupEnv
	Environ       = stdlibos.Environ
	Executable    = stdlibos.Executable
	Getwd         = stdlibos.Getwd
	Getpid        = stdlibos.Getpid
	Getppid       = stdlibos.Getppid
	Getuid        = stdlibos.Getuid
	Geteuid       = stdlibos.Geteuid
	Getgid        = stdlibos.Getgid
	Getegid       = stdlibos.Getegid
	Hostname      = stdlibos.Hostname
	TempDir       = stdlibos.TempDir
	UserCacheDir  = stdlibos.UserCacheDir
	UserConfigDir = stdlibos.UserConfigDir
	UserHomeDir   = stdlibos.UserHomeDir
	Pipe          = stdlibos.Pipe
	IsExist       = stdlibos.IsExist
	IsNotExist    = stdlibos.IsNotExist
	IsPermission  = stdlibos.IsPermission
	IsTimeout     = stdlibos.IsTimeout
	SameFile      = stdlibos.SameFile
	Exit          = stdlibos.Exit
)

var dangerousExactEnvKeys = map[string]bool{
	"BASH_ENV":      true,
	"ENV":           true,
	"IFS":           true,
	"GCONV_PATH":    true,
	"HOSTALIASES":   true,
	"NODE_OPTIONS":  true,
	"PYTHONPATH":    true,
	"PYTHONINSPECT": true,
	"PERL5OPT":      true,
	"RUBYOPT":       true,
}

func isDangerousEnvKey(k string) bool {
	up := strings.ToUpper(k)
	if strings.HasPrefix(up, "LD_") || strings.HasPrefix(up, "DYLD_") {
		return true
	}
	return dangerousExactEnvKeys[up]
}

// Setenv sets the value of the environment variable named by key (which must be
// a compile-time constant) to a TrustedEnvValue. Dangerous loader/shell keys
// (LD_*, DYLD_*, BASH_ENV, etc.), malformed keys, and NUL bytes are rejected.
func Setenv(key stringConstant, value TrustedEnvValue) error {
	k := string(key)
	if k == "" || strings.ContainsAny(k, "=\x00") {
		return fmt.Errorf("garden/os: invalid environment key %q", k)
	}
	if isDangerousEnvKey(k) {
		return fmt.Errorf("garden/os: forbidden environment variable %q", k)
	}
	if strings.ContainsRune(value.s, '\x00') {
		return fmt.Errorf("garden/os: NUL byte in environment value for %q", k)
	}
	return stdlibos.Setenv(k, value.s)
}

// Unsetenv unsets the environment variable named by a compile-time constant key.
func Unsetenv(key stringConstant) error {
	k := string(key)
	if k == "" || strings.ContainsAny(k, "=\x00") {
		return fmt.Errorf("garden/os: invalid environment key %q", k)
	}
	return stdlibos.Unsetenv(k)
}

func checkPerm(perm, defaultPerm FileMode) (FileMode, error) {
	if perm == 0 {
		return defaultPerm, nil
	}
	if perm&0o002 != 0 {
		return 0, fmt.Errorf("garden/os: world-writable permission %#o is forbidden", perm)
	}
	if perm&(ModeSetuid|ModeSetgid) != 0 {
		return 0, fmt.Errorf("garden/os: setuid/setgid permission %#o is forbidden", perm)
	}
	return perm, nil
}

// Root confines filesystem operations to a single directory tree, wrapping
// stdlib *os.Root without promoting unsafe mode defaults.
type Root struct {
	inner *stdlibos.Root
}

// OpenRoot opens dir (a TrustedPath) as a confined Root.
func OpenRoot(dir TrustedPath) (*Root, error) {
	r, err := stdlibos.OpenRoot(dir.s)
	if err != nil {
		return nil, err
	}
	return &Root{inner: r}, nil
}

// OpenTempRoot creates a new temporary directory with 0700 permissions, opens
// a Root confined to it, and returns a cleanup function that closes the Root
// and removes the temporary directory.
func OpenTempRoot(pattern stringConstant) (*Root, func() error, error) {
	dir, err := stdlibos.MkdirTemp("", string(pattern))
	if err != nil {
		return nil, nil, err
	}
	if err := stdlibos.Chmod(dir, DefaultDirPerm); err != nil {
		_ = stdlibos.RemoveAll(dir)
		return nil, nil, err
	}
	r, err := stdlibos.OpenRoot(dir)
	if err != nil {
		_ = stdlibos.RemoveAll(dir)
		return nil, nil, err
	}
	cleanup := func() error {
		closeErr := r.Close()
		rmErr := stdlibos.RemoveAll(dir)
		return errors.Join(closeErr, rmErr)
	}
	return &Root{inner: r}, cleanup, nil
}

func (r *Root) Close() error                       { return r.inner.Close() }
func (r *Root) Name() string                       { return r.inner.Name() }
func (r *Root) FS() fs.FS                          { return r.inner.FS() }
func (r *Root) Open(name string) (*File, error)    { return r.inner.Open(name) }
func (r *Root) Stat(name string) (FileInfo, error) { return r.inner.Stat(name) }
func (r *Root) Lstat(name string) (FileInfo, error) {
	return r.inner.Lstat(name)
}
func (r *Root) ReadFile(name string) ([]byte, error) {
	f, err := r.inner.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// ReadFileLimit reads at most maxBytes from name inside r, returning an error
// if the file exceeds maxBytes.
func (r *Root) ReadFileLimit(name string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("garden/os: maxBytes must be positive")
	}
	f, err := r.inner.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("garden/os: file %q exceeds %d byte limit", name, maxBytes)
	}
	return data, nil
}

// ReadDir reads the named directory inside r, returning sorted directory entries.
func (r *Root) ReadDir(name string) ([]DirEntry, error) {
	return fs.ReadDir(r.inner.FS(), name)
}

// Chmod changes the mode of name inside r after validating perm against
// world-writable and setuid/setgid restrictions.
func (r *Root) Chmod(name string, perm FileMode) error {
	p, err := checkPerm(perm, DefaultFilePerm)
	if err != nil {
		return err
	}
	return r.inner.Chmod(name, p)
}

func (r *Root) Remove(name string) error           { return r.inner.Remove(name) }
func (r *Root) RemoveAll(name string) error        { return r.inner.RemoveAll(name) }
func (r *Root) Rename(oldname, newname string) error { return r.inner.Rename(oldname, newname) }

// Unwrap returns the underlying *os.Root for ecosystem interoperability.
func (r *Root) Unwrap() *stdlibos.Root { return r.inner }

// OpenRoot opens a nested Root strictly beneath r.
func (r *Root) OpenRoot(subdir string) (*Root, error) {
	sub, err := r.inner.OpenRoot(subdir)
	if err != nil {
		return nil, err
	}
	return &Root{inner: sub}, nil
}

// Create creates or truncates name inside r with 0600 permissions.
func (r *Root) Create(name string) (*File, error) {
	return r.inner.OpenFile(name, O_RDWR|O_CREATE|O_TRUNC, DefaultFilePerm)
}

// OpenFile opens name inside r, defaulting perm 0 to 0600 and forbidding
// world-writable or setuid/setgid modes.
func (r *Root) OpenFile(name string, flag int, perm FileMode) (*File, error) {
	p, err := checkPerm(perm, DefaultFilePerm)
	if err != nil {
		return nil, err
	}
	return r.inner.OpenFile(name, flag, p)
}

// WriteFile writes data to name inside r, defaulting perm 0 to 0600 and
// forbidding world-writable or setuid/setgid modes.
func (r *Root) WriteFile(name string, data []byte, perm FileMode) error {
	p, err := checkPerm(perm, DefaultFilePerm)
	if err != nil {
		return err
	}
	f, err := r.inner.OpenFile(name, O_WRONLY|O_CREATE|O_TRUNC, p)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	return errors.Join(werr, cerr)
}

// Mkdir creates a directory inside r, defaulting perm 0 to 0700.
func (r *Root) Mkdir(name string, perm FileMode) error {
	p, err := checkPerm(perm, DefaultDirPerm)
	if err != nil {
		return err
	}
	return r.inner.Mkdir(name, p)
}

// MkdirAll creates a directory path inside r, defaulting perm 0 to 0700.
func (r *Root) MkdirAll(name string, perm FileMode) error {
	p, err := checkPerm(perm, DefaultDirPerm)
	if err != nil {
		return err
	}
	return r.inner.MkdirAll(name, p)
}

// Open opens a TrustedPath for reading.
func Open(name TrustedPath) (*File, error) {
	return stdlibos.Open(name.s)
}

// ReadFile reads the named TrustedPath.
func ReadFile(name TrustedPath) ([]byte, error) {
	return stdlibos.ReadFile(name.s)
}

// WriteFile writes data to a TrustedPath with safe permission checks.
func WriteFile(name TrustedPath, data []byte, perm FileMode) error {
	p, err := checkPerm(perm, DefaultFilePerm)
	if err != nil {
		return err
	}
	return stdlibos.WriteFile(name.s, data, p)
}

// Mkdir creates a directory at TrustedPath with safe permission checks.
func Mkdir(name TrustedPath, perm FileMode) error {
	p, err := checkPerm(perm, DefaultDirPerm)
	if err != nil {
		return err
	}
	return stdlibos.Mkdir(name.s, p)
}

// MkdirAll creates a directory tree at TrustedPath with safe permission checks.
func MkdirAll(name TrustedPath, perm FileMode) error {
	p, err := checkPerm(perm, DefaultDirPerm)
	if err != nil {
		return err
	}
	return stdlibos.MkdirAll(name.s, p)
}

// Stat returns FileInfo for a TrustedPath.
func Stat(name TrustedPath) (FileInfo, error) {
	return stdlibos.Stat(name.s)
}

// Lstat returns FileInfo describing a TrustedPath without following symlinks.
func Lstat(name TrustedPath) (FileInfo, error) {
	return stdlibos.Lstat(name.s)
}

// DirFS returns a filesystem for the tree of files rooted at dir.
func DirFS(dir TrustedPath) fs.FS {
	return stdlibos.DirFS(dir.s)
}

// ReadDir reads the named TrustedPath directory, returning sorted entries.
func ReadDir(name TrustedPath) ([]DirEntry, error) {
	return stdlibos.ReadDir(name.s)
}

// Create creates or truncates a TrustedPath with 0600 permissions.
func Create(name TrustedPath) (*File, error) {
	return stdlibos.OpenFile(name.s, O_RDWR|O_CREATE|O_TRUNC, DefaultFilePerm)
}

// OpenFile opens a TrustedPath with safe permission checks (defaulting 0 to 0600).
func OpenFile(name TrustedPath, flag int, perm FileMode) (*File, error) {
	p, err := checkPerm(perm, DefaultFilePerm)
	if err != nil {
		return nil, err
	}
	return stdlibos.OpenFile(name.s, flag, p)
}

// Remove removes the named TrustedPath file or empty directory.
func Remove(name TrustedPath) error {
	return stdlibos.Remove(name.s)
}

// RemoveAll removes a TrustedPath and any children it contains.
func RemoveAll(name TrustedPath) error {
	return stdlibos.RemoveAll(name.s)
}

// Rename renames (moves) oldpath to newpath.
func Rename(oldpath, newpath TrustedPath) error {
	return stdlibos.Rename(oldpath.s, newpath.s)
}

// CreateTemp creates a new temporary file in dir (or the default temp dir if
// dir is the zero TrustedPath) using a compile-time constant pattern.
func CreateTemp(dir TrustedPath, pattern stringConstant) (*File, error) {
	return stdlibos.CreateTemp(dir.s, string(pattern))
}

// MkdirTemp creates a new temporary directory in dir (or the default temp dir
// if dir is the zero TrustedPath) using a compile-time constant pattern.
func MkdirTemp(dir TrustedPath, pattern stringConstant) (string, error) {
	return stdlibos.MkdirTemp(dir.s, string(pattern))
}
