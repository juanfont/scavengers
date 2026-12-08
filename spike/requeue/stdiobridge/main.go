// Command stdiobridge copies stdin and stdout to a TCP address. The spike runs
// it in rq-srv through docker exec, because the host can't reach the
// containers' network from the sandbox the spike ran in.
package main

import (
	"io"
	"net"
	"os"
)

func main() {
	c, err := net.Dial("tcp", os.Args[1])
	if err != nil {
		os.Exit(1)
	}
	go func() { io.Copy(c, os.Stdin); c.(*net.TCPConn).CloseWrite() }()
	io.Copy(os.Stdout, c)
}
