package main

import (
	"fmt"
	"os"

	"github.com/empijei/garden/tools/gardenlint"
	"github.com/empijei/garden/tools/internal/version"
	"golang.org/x/tools/go/analysis/singlechecker"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(version.String())
		return
	}
	singlechecker.Main(gardenlint.Analyzer)
}
