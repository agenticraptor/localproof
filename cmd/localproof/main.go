// Command localproof runs any program inside a network-monitored sandbox and
// prints a signed "privacy receipt" — proof of every connection it tried to
// make, and whether a single byte was allowed to leave your machine.
package main

import (
	"os"

	"github.com/agenticraptor/localproof/internal/cli"
)

func main() {
	os.Exit(cli.Execute())
}
