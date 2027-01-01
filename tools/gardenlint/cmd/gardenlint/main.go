package main

import (
	"github.com/empijei/garden/tools/gardenlint"
	"golang.org/x/tools/go/analysis/singlechecker"
)

func main() {
	singlechecker.Main(gardenlint.Analyzer)
}
