package main

import (
	"os"

	"github.com/cyberhub/certops/internal/cli"
)

func main() {
	if err := cli.NewRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}
