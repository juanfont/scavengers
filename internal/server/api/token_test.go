package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
)

// The session cookie is Secure whenever the portal is reached over HTTPS.
func TestSessionCookieSecure(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*types.Config)
		secure bool
	}{
		"plain http":    {func(c *types.Config) {}, false},
		"https address": {func(c *types.Config) { c.AdvertiseURL = "https://scav.example.com" }, true},
		"portal tls": {func(c *types.Config) {
			c.Portal = types.PortalConfig{TLSCert: "cert.pem", TLSKey: "key.pem"}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newTestEnvWith(t, tc.change)
			c := e.signIn(t, "owner@example.com", false, false)
			if c.Secure != tc.secure {
				t.Fatalf("Secure = %v, want %v", c.Secure, tc.secure)
			}
			if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("HttpOnly %v, SameSite %v, want HttpOnly and Lax", c.HttpOnly, c.SameSite)
			}
		})
	}
}

func TestMachineTokenEndpoint(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "Owner@Example.com", false, false)
	other := e.signIn(t, "other@example.com", false, false)
	adminOff := e.signIn(t, "admin@example.com", true, false)
	adminOn := e.signIn(t, "admin2@example.com", true, true)

	first, _, machineID := e.enrolled(t, owner)
	path := "/api/machines/" + machineID + "/token"

	if rec := e.do(t, http.MethodPost, path, nil, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("signed out token = %d", rec.Code)
	}
	// Someone else's machine looks like no machine at all.
	for name, cookie := range map[string]*http.Cookie{"another user": other, "admin outside admin mode": adminOff} {
		if rec := e.do(t, http.MethodPost, path, nil, cookie, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("%s token = %d", name, rec.Code)
		}
	}
	if rec := e.do(t, http.MethodPost, "/api/machines/nosuchid/token", nil, adminOn, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown machine token = %d", rec.Code)
	}

	newToken := func(cookie *http.Cookie) string {
		t.Helper()
		rec := e.do(t, http.MethodPost, path, nil, cookie, "192.0.2.9:1")
		if rec.Code != http.StatusOK {
			t.Fatalf("token = %d %q", rec.Code, rec.Body.String())
		}
		var body struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Token == "" {
			t.Fatalf("token body %q: %v", rec.Body.String(), err)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("Cache-Control %q", rec.Header().Get("Cache-Control"))
		}
		return body.Token
	}
	tok := newToken(owner)
	newToken(adminOn)

	var entries []struct {
		ResourceID string  `db:"resource_id"`
		Actor      *string `db:"actor_user_id"`
		IP         *string `db:"ip_address"`
		Changes    *string `db:"changes"`
	}
	if err := e.db.DB().Select(&entries,
		"SELECT resource_id, actor_user_id, ip_address, changes FROM audit_log WHERE action = 'machine.token'"); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("%d machine.token audit entries, want 2", len(entries))
	}
	for _, en := range entries {
		if en.ResourceID != machineID || en.Actor == nil || en.IP == nil || *en.IP != "192.0.2.9" {
			t.Fatalf("audit entry %+v", en)
		}
		if en.Changes != nil && strings.Contains(*en.Changes, tok) {
			t.Fatalf("audit entry carries the token: %s", *en.Changes)
		}
	}

	// A second install with the new token replaces the first one.
	req, priv2 := signedReq(t, tok)
	rec := e.enrol(t, req, priv2, "192.0.2.1:1")
	if rec.Code != http.StatusOK {
		t.Fatalf("enrol with the new token = %d %q", rec.Code, rec.Body.String())
	}
	var second joinproto.EnrolResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &second); err != nil {
		t.Fatal(err)
	}
	if second.NodeName != "scav-"+machineID+"-2" {
		t.Fatalf("second install is %s", second.NodeName)
	}
	if st := e.state(t, first.NodeName); st != enrol.StateRetired {
		t.Fatalf("first install is %s after the second enrolled, want retired", st)
	}
	if st := e.state(t, second.NodeName); st != enrol.StatePending {
		t.Fatalf("second install is %s", st)
	}

	// A retired machine gets no token.
	if rec := e.do(t, http.MethodPost, "/api/machines/"+machineID+"/retire", nil, adminOn, ""); rec.Code != http.StatusOK {
		t.Fatalf("retire = %d", rec.Code)
	}
	if rec := e.do(t, http.MethodPost, path, nil, owner, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("token for a retired machine = %d", rec.Code)
	}
}

// The owner sees a machine an admin added with their email in another case.
func TestMachinesOwnerCase(t *testing.T) {
	e := newTestEnv(t)
	owner := e.signIn(t, "Owner@Example.com", false, false)
	m, _, err := e.app.enrol.CreateMachine(t.Context(), "owner@EXAMPLE.com", "rtx4090-24g", "")
	if err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, http.MethodGet, "/api/machines", nil, owner, "")
	var ms []enrol.Machine
	if err := json.Unmarshal(rec.Body.Bytes(), &ms); err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms[0].ID != m.ID {
		t.Fatalf("owner sees %+v", ms)
	}
}
