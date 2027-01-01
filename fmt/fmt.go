// Package fmt provides a hardened replacement for fmt requiring compile-time
// string constants for all format strings (preventing format-string injection).
package fmt

import (
	stdfmt "fmt"
	"io"
)

type stringConstant string

type (
	Stringer   = stdfmt.Stringer
	GoStringer = stdfmt.GoStringer
	Formatter  = stdfmt.Formatter
	State      = stdfmt.State
	ScanState  = stdfmt.ScanState
	Scanner    = stdfmt.Scanner
)

var (
	Print    = stdfmt.Print
	Println  = stdfmt.Println
	Sprint   = stdfmt.Sprint
	Sprintln = stdfmt.Sprintln
	Append   = stdfmt.Append
	Appendln = stdfmt.Appendln
	Fprint   = stdfmt.Fprint
	Fprintln = stdfmt.Fprintln
	Scan     = stdfmt.Scan
	Scanln   = stdfmt.Scanln
	Fscan    = stdfmt.Fscan
	Fscanln  = stdfmt.Fscanln
	Sscan    = stdfmt.Sscan
	Sscanln  = stdfmt.Sscanln
)

func Printf(format stringConstant, a ...any) (n int, err error) {
	return stdfmt.Printf(string(format), a...)
}

func Sprintf(format stringConstant, a ...any) string {
	return stdfmt.Sprintf(string(format), a...)
}

func Fprintf(w io.Writer, format stringConstant, a ...any) (n int, err error) {
	return stdfmt.Fprintf(w, string(format), a...)
}

func Errorf(format stringConstant, a ...any) error {
	return stdfmt.Errorf(string(format), a...)
}

func Sscanf(str string, format stringConstant, a ...any) (n int, err error) {
	return stdfmt.Sscanf(str, string(format), a...)
}

func Fscanf(r io.Reader, format stringConstant, a ...any) (n int, err error) {
	return stdfmt.Fscanf(r, string(format), a...)
}

func Scanf(format stringConstant, a ...any) (n int, err error) {
	return stdfmt.Scanf(string(format), a...)
}

func Appendf(b []byte, format stringConstant, a ...any) []byte {
	return stdfmt.Appendf(b, string(format), a...)
}
