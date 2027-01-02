package main

import (
	"io/fs"
	"os"
	"text/template"
)

var blocklist = map[string]bool{
	".github":              true,
	".git":                 true,
	"docs":                 true,
	"internal":             true,
	"tools":                true,
	"legacyconversions":    true,
	"uncheckedconversions": true,
}

var tplSrc = `package gardenmigrate

var supportedPkgs = []string{
{{ range . }}	"{{.}}",
{{ end -}}
}
`

var tpl = template.Must(template.New("src").Parse(tplSrc))

func main() {
	var out []string
	cur := os.DirFS(".")
	fs.WalkDir(cur, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		if d.Name() == "." {
			return nil
		}
		if blocklist[d.Name()] {
			return fs.SkipDir
		}
		out = append(out, path)
		return nil
	})
	tpl.Execute(os.Stdout, out)
}
