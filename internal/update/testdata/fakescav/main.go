// Command fakescav is a stand-in for scav in tests: a Go binary whose
// version is set at build time like scav's.
package main

import (
	"fmt"

	"github.com/juanfont/scavengers/internal/version"
)

func main() { fmt.Println(version.String()) }
