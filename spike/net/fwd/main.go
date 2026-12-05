// Command fwd joins Scav's tailnet with tsnet and forwards a local TCP port
// to the API server over it. Nothing of the tailnet reaches the kernel: no
// interface, no routes, no firewall rules, so a Tailscale the machine already
// runs is left alone.
//
//	TS_AUTHKEY=... fwd -control http://hs-scav:8080 -dir /var/lib/scav-ts \
//	    -listen 127.0.0.1:16443 -target 100.64.0.1:6443
package main

import (
	"context"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"time"

	"tailscale.com/tsnet"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:16443", "local address")
	target := flag.String("target", "", "host:port on the tailnet")
	control := flag.String("control", "", "control server URL")
	dir := flag.String("dir", "/var/lib/scav-ts", "tsnet state directory")
	hostname := flag.String("hostname", "", "tailnet hostname")
	port := flag.Uint("port", 41642, "UDP port for WireGuard; kept off 41641, the port a machine's own tailscaled uses")
	flag.Parse()

	srv := &tsnet.Server{
		Dir:        *dir,
		Hostname:   *hostname,
		Port:       uint16(*port),
		ControlURL: *control,
		AuthKey:    os.Getenv("TS_AUTHKEY"),
		Logf:       func(string, ...any) {}, // tsnet is chatty; errors still surface below
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	st, err := srv.Up(ctx)
	cancel()
	if err != nil {
		log.Fatalf("tsnet up: %v", err)
	}
	log.Printf("on the tailnet as %v", st.TailscaleIPs)

	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("forwarding %s -> %s over tsnet", *listen, *target)
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer c.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			u, err := srv.Dial(ctx, "tcp", *target)
			cancel()
			if err != nil {
				log.Printf("dial %s: %v", *target, err)
				return
			}
			defer u.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(u, c); done <- struct{}{} }()
			go func() { io.Copy(c, u); done <- struct{}{} }()
			<-done
		}()
	}
}
