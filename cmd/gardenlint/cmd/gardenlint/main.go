package main

import (
	"github.com/empijei/garden/cmd/gardenlint"
	"golang.org/x/tools/go/analysis/singlechecker"
)

func main() {
	singlechecker.Main(gardenlint.Analyzer)
}
