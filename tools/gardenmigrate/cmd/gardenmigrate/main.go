package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/empijei/garden/tools/gardenmigrate"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: gardenmigrate <rewrite|burndown> [flags] <dir>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "burndown":
		fs := flag.NewFlagSet("burndown", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "output JSON report")
		maxLegacy := fs.Int("max", -1, "fail if legacyconversions count exceeds this limit (-1 disables)")
		writeBaseline := fs.String("write-baseline", "", "write .garden-baseline.json ratchet file to this path")
		_ = fs.Parse(os.Args[2:])
		dir := "."
		if fs.NArg() > 0 {
			dir = fs.Arg(0)
		}
		rep, err := gardenmigrate.Burndown(dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if *writeBaseline != "" {
			data, err := rep.FormatJSON()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			if err := os.WriteFile(*writeBaseline, data, 0o600); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		if *asJSON {
			data, err := rep.FormatJSON()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Println(string(data))
		} else {
			fmt.Print(rep.FormatText())
		}
		if *maxLegacy >= 0 && rep.LegacyCount > *maxLegacy {
			fmt.Fprintf(os.Stderr, "legacyconversions count %d exceeds ratchet limit %d\n", rep.LegacyCount, *maxLegacy)
			os.Exit(1)
		}
	case "rewrite":
		fs := flag.NewFlagSet("rewrite", flag.ExitOnError)
		write := fs.Bool("write", false, "write changes to disk")
		_ = fs.Parse(os.Args[2:])
		dir := "."
		if fs.NArg() > 0 {
			dir = fs.Arg(0)
		}
		modified, err := gardenmigrate.Rewrite(dir, *write)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, f := range modified {
			fmt.Println(f)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected rewrite or burndown)\n", os.Args[1])
		os.Exit(2)
	}
}
