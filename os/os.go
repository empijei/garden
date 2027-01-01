// Package os provides a hardened replacement for os built around os.Root
// confinement, compile-time TrustedPath constants, and restrictive default modes.
package os

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	stdlibos "os"
	"path"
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

	Getenv    = stdlibos.Getenv
	LookupEnv = stdlibos.LookupEnv
	Exit      = stdlibos.Exit
)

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

func (r *Root) Remove(name string) error { return r.inner.Remove(name) }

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
// Implemented on top of Root.Mkdir for Go 1.24 compatibility.
func (r *Root) MkdirAll(name string, perm FileMode) error {
	p, err := checkPerm(perm, DefaultDirPerm)
	if err != nil {
		return err
	}
	if name == "" || name == "." {
		return nil
	}
	clean := path.Clean(strings.ReplaceAll(name, "\\", "/"))
	if !fs.ValidPath(clean) {
		return &PathError{Op: "mkdirall", Path: name, Err: ErrInvalid}
	}
	var cur string
	for _, part := range strings.Split(clean, "/") {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		if err := r.inner.Mkdir(cur, p); err != nil {
			if errors.Is(err, ErrExist) {
				if fi, serr := r.inner.Stat(cur); serr == nil && fi.IsDir() {
					continue
				}
			}
			return err
		}
	}
	return nil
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
