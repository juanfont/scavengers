package server

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"

	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/tailnet"
	"tailscale.com/envknob"
)

func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		c, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().(*net.UDPAddr).Port
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// Headscale and the portal database both register a SQLite driver. They must
// share one, or the binary panics at init.
func TestHeadscaleAndPortalShareSQLite(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "portal.db"), database.BaseSchema())
	if err != nil {
		t.Fatalf("open portal database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	var one int
	if err := db.DB().Get(&one, "SELECT 1"); err != nil || one != 1 {
		t.Fatalf("query: %d, %v", one, err)
	}

	envknob.SetenvForTest(t, "HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR",
		fmt.Sprintf("127.0.0.1:%d", freePort(t, "tcp")))
	port := freePort(t, "tcp")
	tn, err := tailnet.Start(context.Background(), tailnet.Config{
		ServerURL:  fmt.Sprintf("http://127.0.0.1:%d", port),
		ListenAddr: fmt.Sprintf("127.0.0.1:%d", port),
		DataDir:    t.TempDir(),
		STUNAddr:   fmt.Sprintf("127.0.0.1:%d", freePort(t, "udp")),
	})
	if err != nil {
		t.Fatalf("start tailnet: %v", err)
	}
	t.Cleanup(func() { tn.Close() })
}
