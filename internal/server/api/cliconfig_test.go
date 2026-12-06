package api

import (
	"net/http"
	"testing"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/juanfont/scavengers/internal/server/types"
)

func TestCLIConfig(t *testing.T) {
	var issuer string
	e := newTestEnvWith(t, func(c *types.Config) {
		c.AdvertiseURL = "https://scav.example.com/"
		c.OIDC.CLIClientID = "scav-cli"
		issuer = c.OIDC.Issuer
		c.Classes = []string{"rtx4090-24g", "a100-80g"}
		c.Slots = map[string]types.Slot{
			"rtx4090-24g": {CPU: resource.MustParse("8"), Memory: resource.MustParse("32Gi")},
			"a100-80g":    {CPU: resource.MustParse("16"), Memory: resource.MustParse("128Gi")},
		}
		c.Teams = []types.Team{{Name: "team-b"}, {Name: "team-a"}}
	})
	rec := e.do(t, http.MethodGet, "/api/cli/config", nil, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, body %q", rec.Code, rec.Body.String())
	}
	want := `{"issuer":"` + issuer + `","client_id":"scav-cli","api_server":"https://scav.example.com/k8s",` +
		`"classes":[{"name":"a100-80g","cpu":"16","memory":"128Gi"},{"name":"rtx4090-24g","cpu":"8","memory":"32Gi"}],` +
		`"teams":["team-a","team-b"]}` + "\n"
	if got := rec.Body.String(); got != want {
		t.Fatalf("body\n got %s\nwant %s", got, want)
	}
}
