// Command secret runs commands with secrets in their environment and manages the stores that hold
// them. Users and agents run it; all behaviour lives in internal/cli. The rule to keep: main only
// wires the process streams and the version into cli.Main.
package main

import (
	"io"
	"os"

	"github.com/avhn/secret/internal/cli"
)

// version is set with -ldflags "-X main.version=<version>" when building a release.
var version = "dev"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	cli.Version = version
	return cli.Main(args, os.Stdin, stdout, stderr)
}
