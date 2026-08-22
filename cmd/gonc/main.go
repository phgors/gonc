package main

import (
	"os"

	"github.com/threatexpert/gonc/v3/internal/cli"
)

func main() {
	os.Exit(cli.Execute(os.Args[1:]))
}
