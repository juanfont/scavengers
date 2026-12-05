// Command juangocheck only proves juango's libraries build next to the
// embedded Headscale in one module. Throwaway.
package main

import (
	_ "github.com/juanfont/headscale/hscontrol"
	_ "github.com/juanfont/juango/admin"
	_ "github.com/juanfont/juango/auth"
	_ "github.com/juanfont/juango/database"
)

func main() {}
