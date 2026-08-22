package main

import (
	"os"

	"github.com/threatexpert/gonc/v4/internal/cli"
)

func main() {
	os.Exit(cli.Execute(os.Args[1:]))
}
