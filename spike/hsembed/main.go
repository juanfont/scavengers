// Command hsembed is a throwaway spike: Headscale running inside the same
// process as a tsnet node, as the Scav server would.
//
//	hsembed server <dir>   Headscale on 127.0.0.1:18080, a tsnet node "scav-server"
//	                       listening on :6443 on the tailnet, a key in <dir>/agent.key
//	hsembed client <dir>   a tsnet node that joins with that key and dials
//	                       scav-server:6443 through the tailnet
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/juanfont/headscale/hscontrol"
	"github.com/juanfont/headscale/hscontrol/config"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tsnet"
)

var controlURL = envOr("HSEMBED_CONTROL", "http://127.0.0.1:18080")

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: hsembed server|client <dir>")
	}
	dir := os.Args[2]
	var err error
	switch os.Args[1] {
	case "server":
		err = server(dir)
	case "client":
		err = client(dir)
	}
	if err != nil {
		log.Fatal(err)
	}
}

const configTmpl = `server_url: %[1]s
listen_addr: 0.0.0.0:18080
metrics_listen_addr: 127.0.0.1:19090
noise:
  private_key_path: %[2]s/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: scav
    region_name: Scav embedded DERP
    stun_listen_addr: 0.0.0.0:3478
    private_key_path: %[2]s/derp_server_private.key
    automatically_add_embedded_derp_region: true
  urls: []
  paths: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: %[2]s/db.sqlite
dns:
  magic_dns: false
  override_local_dns: false
  nameservers:
    global: []
unix_socket: %[2]s/headscale.sock
unix_socket_permission: "0770"
log:
  level: warn
`

const derpMap = `regions:
  900:
    regionid: 900
    regioncode: none
    regionname: placeholder
    nodes:
      - name: 900a
        regionid: 900
        hostname: derp.invalid
        stunport: 3478
        derpport: 443
`

func server(dir string) error {
	if os.Getenv("HSEMBED_EXTERNAL") != "" {
		key, err := os.ReadFile(filepath.Join(dir, "agent.key"))
		if err != nil {
			return err
		}
		return serveNode(dir, strings.TrimSpace(string(key)))
	}
	hsDir := filepath.Join(dir, "headscale")
	if err := os.MkdirAll(hsDir, 0o700); err != nil {
		return err
	}
	cfgPath := filepath.Join(hsDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(configTmpl, controlURL, hsDir)), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(hsDir, "derp.yaml"), []byte(derpMap), 0o600); err != nil {
		return err
	}
	loaded, err := config.Load(cfgPath, true, os.Environ())
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	ctx := context.Background()
	app, err := hscontrol.NewHeadscale(ctx, loaded.Config)
	if err != nil {
		return fmt.Errorf("new headscale: %w", err)
	}
	go func() {
		if err := app.Serve(ctx); err != nil {
			log.Printf("headscale serve: %v", err)
		}
		os.Exit(0) // Serve returns when it is told to stop
	}()
	t0 := time.Now()
	for {
		r, err := http.Get(controlURL + "/health")
		if err == nil {
			r.Body.Close()
			break
		}
		if time.Since(t0) > 20*time.Second {
			return fmt.Errorf("headscale not up: %w", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	log.Printf("headscale up in %s", time.Since(t0).Round(time.Millisecond))

	st := app.GetState()
	users, err := st.ListUsersWithFilter(&types.User{Name: "scav"})
	if err != nil {
		return err
	}
	var user *types.User
	if len(users) > 0 {
		user = &users[0]
		log.Printf("user scav exists (restart)")
	} else {
		u, ch, err := st.CreateUser(types.User{Name: "scav"})
		if err != nil {
			return err
		}
		app.Change(ch)
		user = u
		log.Printf("user scav created")
	}
	exp := time.Now().Add(time.Hour)
	key, err := st.CreatePreAuthKey(user.TypedID(), true, false, &exp, nil)
	if err != nil {
		return fmt.Errorf("preauth key: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.key"), []byte(key.Key), 0o600); err != nil {
		return err
	}
	return serveNode(dir, key.Key)
}

// serveNode runs the server's tsnet node and a listener on the tailnet.
func serveNode(dir, authKey string) error {
	ts := &tsnet.Server{
		Dir:        filepath.Join(dir, "server-tsnet"),
		Hostname:   "scav-server",
		ControlURL: controlURL,
		AuthKey:    authKey,
		Port:       41650,
		Logf:       logf(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	status, err := ts.Up(ctx)
	cancel()
	if err != nil {
		return fmt.Errorf("server tsnet up: %w", err)
	}
	log.Printf("server tsnet node %v", status.TailscaleIPs)
	if err := os.WriteFile(filepath.Join(dir, "server.ip"), []byte(status.TailscaleIPs[0].String()), 0o600); err != nil {
		return err
	}
	ln, err := ts.Listen("tcp", ":6443")
	if err != nil {
		return err
	}
	log.Printf("listening on the tailnet :6443")
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			fmt.Fprintf(c, "hello from the scav server, you are %s\n", c.RemoteAddr())
		}(c)
	}
}

// logf logs tsnet internals when HSEMBED_DEBUG is set.
func logf() func(string, ...any) {
	if os.Getenv("HSEMBED_DEBUG") == "" {
		return func(string, ...any) {}
	}
	return log.Printf
}

func client(dir string) error {
	key, err := os.ReadFile(filepath.Join(dir, "agent.key"))
	if err != nil {
		return err
	}
	ip, err := os.ReadFile(filepath.Join(dir, "server.ip"))
	if err != nil {
		return err
	}
	ts := &tsnet.Server{
		Dir:        filepath.Join(dir, "client-tsnet"),
		Hostname:   "agent-1",
		ControlURL: controlURL,
		AuthKey:    strings.TrimSpace(string(key)),
		Port:       41651,
		Logf:       logf(),
	}
	defer ts.Close()
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	status, err := ts.Up(ctx)
	if err != nil {
		return fmt.Errorf("client tsnet up: %w", err)
	}
	log.Printf("client tsnet node %v after %s", status.TailscaleIPs, time.Since(t0).Round(time.Millisecond))
	var c net.Conn
	for {
		// Short attempts: a dial issued before the node is really
		// connected must not hold the whole budget.
		actx, acancel := context.WithTimeout(ctx, 3*time.Second)
		c, err = ts.Dial(actx, "tcp", strings.TrimSpace(string(ip))+":6443")
		acancel()
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return fmt.Errorf("dial server: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	defer c.Close()
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadString('\n')
	if err != nil {
		return err
	}
	log.Printf("dialled through the tailnet after %s: %s", time.Since(t0).Round(time.Millisecond), strings.TrimSpace(line))
	return nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
