package main

import (
	"os"

	"github.com/threatexpert/gonc/v3/internal/apps"
	"github.com/threatexpert/gonc/v3/internal/misc"
)

func main() {
	console := &misc.ConsoleIO{}
	os.Exit(apps.App_Netcat_main(console, os.Args[1:]))
}
