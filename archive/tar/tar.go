// Package tar provides hardened archive extraction defending against path
// traversal, symlink/hardlink/device escapes, and decompression bombs.
package tar

import (
	stdtar "archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	gardenos "github.com/empijei/garden/os"
	"github.com/empijei/garden/path/filepath"
)

type (
	Header = stdtar.Header
	Reader = stdtar.Reader
	Writer = stdtar.Writer
)

const (
	TypeReg = stdtar.TypeReg
	TypeDir = stdtar.TypeDir
)

var (
	NewReader = stdtar.NewReader
	NewWriter = stdtar.NewWriter
)

// Limits caps total bytes, per-file bytes, entry count, and path depth.
// By default extracted files are masked to 0600 (owner read/write only); set
// PreserveExecBit to retain the owner execute bit (0700).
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

// ExtractToRoot safely extracts tr strictly inside dest, allowing only regular
// files and directories and enforcing path confinement and size/count limits.
func ExtractToRoot(tr *Reader, dest *gardenos.Root, limits Limits) error {
	if tr == nil || dest == nil {
		return errors.New("garden/archive/tar: nil reader or destination root")
	}
	lim := limits.normalized()
	var entries int
	var totalWritten int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		entries++
		if entries > lim.MaxEntries {
			return fmt.Errorf("garden/archive/tar: entry count exceeds limit %d", lim.MaxEntries)
		}
		if hdr.Typeflag != TypeReg && hdr.Typeflag != TypeDir && hdr.Typeflag != stdtar.TypeRegA {
			return fmt.Errorf("garden/archive/tar: disallowed entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
		rawName := strings.TrimSuffix(hdr.Name, "/")
		if hdr.Typeflag == TypeDir && (rawName == "" || rawName == ".") {
			continue
		}
		if rawName == "" || strings.ContainsRune(rawName, '\\') || strings.ContainsRune(rawName, '\x00') || strings.HasPrefix(rawName, "/") {
			return fmt.Errorf("garden/archive/tar: invalid entry path %q", hdr.Name)
		}
		clean := path.Clean(rawName)
		localPath, err := filepath.SafeRelJoin(strings.Split(clean, "/")...)
		if err != nil {
			return fmt.Errorf("garden/archive/tar: unsafe entry path %q: %w", hdr.Name, err)
		}
		if len(strings.Split(clean, "/")) > lim.MaxPathDepth {
			return fmt.Errorf("garden/archive/tar: entry %q exceeds max path depth %d", hdr.Name, lim.MaxPathDepth)
		}
		if hdr.Typeflag == TypeDir {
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
		mask := gardenos.FileMode(0o600)
		if lim.PreserveExecBit {
			mask = 0o700
		}
		fileMode := hdr.FileInfo().Mode().Perm() & mask
		if fileMode == 0 {
			fileMode = 0o600
		}
		out, err := dest.OpenFile(localPath, gardenos.O_WRONLY|gardenos.O_CREATE|gardenos.O_EXCL, fileMode)
		if err != nil {
			return err
		}
		maxForFile := lim.MaxSingleFileBytes
		if rem := lim.MaxTotalBytes - totalWritten; rem < maxForFile {
			maxForFile = rem
		}
		n, copyErr := io.Copy(out, io.LimitReader(tr, maxForFile+1))
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if n > maxForFile {
			_ = dest.Remove(localPath)
			return fmt.Errorf("garden/archive/tar: extraction limit exceeded on %q", hdr.Name)
		}
		if closeErr != nil {
			return closeErr
		}
		totalWritten += n
	}
}
