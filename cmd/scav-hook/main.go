// Command scav-hook is the OCI createRuntime hook. It runs on every container
// start, so it stays a small binary apart from scav. The state is on stdin.
package main

import (
	"os"

	"github.com/juanfont/scavengers/internal/agent/hook"
)

func main() {
	os.Exit(hook.Run(os.Stdin, os.Stderr))
}
