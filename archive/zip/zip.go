// Package zip provides hardened archive extraction defending against Zip Slip,
// symlink/device escapes, and zip bombs (counting actual decompressed bytes).
package zip

import (
	stdzip "archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	gardenos "github.com/empijei/garden/os"
	"github.com/empijei/garden/path/filepath"
)

type (
	Reader     = stdzip.Reader
	ReadCloser = stdzip.ReadCloser
	File       = stdzip.File
	FileHeader = stdzip.FileHeader
	Writer     = stdzip.Writer
)

var (
	NewReader = stdzip.NewReader
	NewWriter = stdzip.NewWriter
)

// Limits caps total bytes, per-file bytes, entry count, and path depth.
// Zero fields fall back to safe defaults. By default extracted files are
// masked to 0600 (owner read/write only); set PreserveExecBit to retain the
// owner execute bit (0700).
type Limits struct {
	MaxTotalBytes      int64
	MaxSingleFileBytes int64
	MaxEntries         int
	MaxPathDepth       int
	PreserveExecBit    bool
}

func (l Limits) normalized() Limits {
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = 128 << 20
	}
	if l.MaxSingleFileBytes <= 0 {
		l.MaxSingleFileBytes = 32 << 20
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = 10_000
	}
	if l.MaxPathDepth <= 0 {
		l.MaxPathDepth = 32
	}
	return l
}

// ExtractToRoot safely extracts zr strictly inside dest, rejecting absolute
// paths, ".." traversal, symlinks/devices, excessive nesting, and zip bombs.
func ExtractToRoot(zr *Reader, dest *gardenos.Root, limits Limits) error {
	if zr == nil || dest == nil {
		return errors.New("garden/archive/zip: nil reader or destination root")
	}
	lim := limits.normalized()
	if len(zr.File) > lim.MaxEntries {
		return fmt.Errorf("garden/archive/zip: entry count %d exceeds limit %d", len(zr.File), lim.MaxEntries)
	}
	var totalWritten int64
	for _, f := range zr.File {
		mode := f.Mode()
		if mode&fs.ModeSymlink != 0 || mode&fs.ModeDevice != 0 || mode&fs.ModeNamedPipe != 0 || mode&fs.ModeSocket != 0 {
			return fmt.Errorf("garden/archive/zip: disallowed special file %q (%v)", f.Name, mode)
		}
		isDir := f.FileInfo().IsDir()
		rawName := strings.TrimSuffix(f.Name, "/")
		if isDir && (rawName == "" || rawName == ".") {
			continue
		}
		if rawName == "" || strings.ContainsRune(rawName, '\\') || strings.ContainsRune(rawName, '\x00') || strings.HasPrefix(rawName, "/") {
			return fmt.Errorf("garden/archive/zip: invalid entry path %q", f.Name)
		}
		clean := path.Clean(rawName)
		localPath, err := filepath.SafeRelJoin(strings.Split(clean, "/")...)
		if err != nil {
			return fmt.Errorf("garden/archive/zip: unsafe entry path %q: %w", f.Name, err)
		}
		if depth := len(strings.Split(clean, "/")); depth > lim.MaxPathDepth {
			return fmt.Errorf("garden/archive/zip: entry %q exceeds max path depth %d", f.Name, lim.MaxPathDepth)
		}
		if isDir {
			if err := dest.MkdirAll(localPath, 0o700); err != nil {
				return err
			}
			continue
		}
		if parent := path.Dir(clean); parent != "." {
			pLocal, err := filepath.SafeRelJoin(strings.Split(parent, "/")...)
			if err != nil {
				return err
			}
			if err := dest.MkdirAll(pLocal, 0o700); err != nil {
				return err
			}
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mask := gardenos.FileMode(0o600)
		if lim.PreserveExecBit {
			mask = 0o700
		}
		fileMode := mode.Perm() & mask
		if fileMode == 0 {
			fileMode = 0o600
		}
		out, err := dest.OpenFile(localPath, gardenos.O_WRONLY|gardenos.O_CREATE|gardenos.O_EXCL, fileMode)
		if err != nil {
			_ = rc.Close()
			return err
		}
		maxForFile := lim.MaxSingleFileBytes
		if rem := lim.MaxTotalBytes - totalWritten; rem < maxForFile {
			maxForFile = rem
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, maxForFile+1))
		_ = rc.Close()
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if n > maxForFile {
			_ = dest.Remove(localPath)
			return fmt.Errorf("garden/archive/zip: extraction limit exceeded on %q", f.Name)
		}
		if closeErr != nil {
			return closeErr
		}
		totalWritten += n
	}
	return nil
}
