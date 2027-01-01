// Package filepath provides root-confined path helpers and safe lexical
// utilities. Do not use Join as a security boundary; pair SafeRelJoin with os.Root.
package filepath

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	stdlibfp "path/filepath"
	"strings"

	gardenos "github.com/empijei/garden/os"
)

const (
	Separator     = stdlibfp.Separator
	ListSeparator = stdlibfp.ListSeparator
)

var (
	Base      = stdlibfp.Base
	Ext       = stdlibfp.Ext
	IsLocal   = stdlibfp.IsLocal
	Clean     = stdlibfp.Clean
	Match     = stdlibfp.Match
	Split     = stdlibfp.Split
	ToSlash   = stdlibfp.ToSlash
	FromSlash = stdlibfp.FromSlash
	Localize  = stdlibfp.Localize
)

// SafeRelJoin validates and joins slash-separated relative path segments into a
// local, clean OS path suitable for passing to os.Root. It rejects empty paths,
// absolute paths, backslashes, NUL bytes, and any ".." escape.
func SafeRelJoin(elems ...string) (string, error) {
	if len(elems) == 0 {
		return "", errors.New("garden/path/filepath: empty path")
	}
	for _, e := range elems {
		if e == "" {
			return "", errors.New("garden/path/filepath: empty path element")
		}
		if strings.ContainsRune(e, '\x00') || strings.ContainsRune(e, '\\') {
			return "", fmt.Errorf("garden/path/filepath: invalid character in path element %q", e)
		}
		if strings.HasPrefix(e, "/") {
			return "", fmt.Errorf("garden/path/filepath: absolute path element %q forbidden", e)
		}
	}
	joined := path.Join(elems...)
	if !fs.ValidPath(joined) || joined == "." {
		return "", fmt.Errorf("garden/path/filepath: path %q escapes root or is invalid", joined)
	}
	return stdlibfp.Localize(joined)
}

// WalkRoot walks the directory tree confined inside root using fs.WalkDir.
func WalkRoot(root *gardenos.Root, fn fs.WalkDirFunc) error {
	if root == nil {
		return errors.New("garden/path/filepath: nil root")
	}
	return fs.WalkDir(root.FS(), ".", fn)
}
