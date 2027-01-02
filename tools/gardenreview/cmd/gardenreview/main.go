package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/empijei/garden/tools/gardenreview"
	"github.com/empijei/garden/tools/internal/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version.String())
		return
	}
	var (
		gitRange      = flag.String("range", "", "git diff range (e.g. origin/main...HEAD); if empty and -diff-file is empty, reads stdin")
		diffFile      = flag.String("diff-file", "", "path to unified diff file")
		format        = flag.String("format", "markdown", "output format: markdown, github, sarif")
		requireAudit  = flag.Bool("require-audit-comment", false, "require '// garden:audit <reason>' on added uncheckedconversions")
		failOnErrors  = flag.Bool("fail-on-errors", true, "exit non-zero if error-severity findings are detected")
	)
	flag.Parse()

	opts := gardenreview.Options{RequireAuditComment: *requireAudit}
	var (
		sum *gardenreview.Summary
		err error
	)
	switch {
	case *diffFile != "":
		data, rerr := os.ReadFile(*diffFile)
		if rerr != nil {
			fmt.Fprintln(os.Stderr, rerr)
			os.Exit(1)
		}
		sum = gardenreview.ReviewDiff(data, opts)
	case *gitRange != "":
		sum, err = gardenreview.ReviewGitRange("", *gitRange, opts)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		data, rerr := io.ReadAll(os.Stdin)
		if rerr != nil {
			fmt.Fprintln(os.Stderr, rerr)
			os.Exit(1)
		}
		sum = gardenreview.ReviewDiff(data, opts)
	}

	switch *format {
	case "markdown", "text":
		fmt.Print(sum.FormatMarkdown())
	case "github":
		fmt.Print(sum.FormatGitHubAnnotations())
	case "sarif":
		out, serr := sum.FormatSARIF()
		if serr != nil {
			fmt.Fprintln(os.Stderr, serr)
			os.Exit(1)
		}
		fmt.Println(string(out))
	default:
		fmt.Fprintf(os.Stderr, "unknown format %q\n", *format)
		os.Exit(2)
	}

	if *failOnErrors && sum.HasErrors() {
		os.Exit(1)
	}
}
