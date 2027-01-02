package main

import (
	"bufio"
	"bytes"
	"log"
	"os"
	"os/exec"
	"slices"
	"strings"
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

func isBlocked(path string) bool {
	return slices.ContainsFunc(strings.Split(path, "/"), func(seg string) bool {
		return blocklist[seg]
	})
}

func main() {
	modCmd := exec.Command("go", "list", "-m")
	modCmd.Stderr = os.Stderr
	modBytes, err := modCmd.Output()
	if err != nil {
		log.Fatalf("go list -m: %v", err)
	}
	prefix := strings.TrimSpace(string(modBytes)) + "/"

	listCmd := exec.Command("go", "list", "./...")
	listCmd.Stderr = os.Stderr
	listBytes, err := listCmd.Output()
	if err != nil {
		log.Fatalf("go list ./...: %v", err)
	}

	var out []string
	scanner := bufio.NewScanner(bytes.NewReader(listBytes))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		rel, ok := strings.CutPrefix(line, prefix)
		if !ok || rel == "" || isBlocked(rel) {
			continue
		}
		out = append(out, rel)
	}
	if err := scanner.Err(); err != nil {
		log.Fatalf("reading go list output: %v", err)
	}
	if err := tpl.Execute(os.Stdout, out); err != nil {
		log.Fatalf("executing template: %v", err)
	}
}
