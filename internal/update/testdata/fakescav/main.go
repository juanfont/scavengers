// Command fakescav is a stand-in for scav in tests: a Go binary whose
// version is set at build time like scav's.
package main

import (
	"fmt"
	"os"

	"github.com/juanfont/scavengers/internal/version"
)

// fail, set with -ldflags -X, makes it exit 1 without printing.
var fail string

func main() {
	if fail != "" {
		os.Exit(1)
	}
	fmt.Println(version.String())
}
