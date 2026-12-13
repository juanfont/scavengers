package api

import (
	"context"
	"net/http"
	"testing"
)

// Any signed-in user can see whether every machine is held.
func TestGlobalHoldEndpoint(t *testing.T) {
	e := newTestEnv(t)
	cookie := e.signIn(t, "user@example.com", false, false)
	if rec := e.do(t, http.MethodGet, "/api/hold", nil, cookie, ""); rec.Code != http.StatusOK || rec.Body.String() != "{\"hold\":false}\n" {
		t.Fatalf("off: %d %q", rec.Code, rec.Body)
	}
	if err := e.app.enrol.SetGlobalHold(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if rec := e.do(t, http.MethodGet, "/api/hold", nil, cookie, ""); rec.Code != http.StatusOK || rec.Body.String() != "{\"hold\":true}\n" {
		t.Fatalf("on: %d %q", rec.Code, rec.Body)
	}
	if rec := e.do(t, http.MethodGet, "/api/hold", nil, nil, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d", rec.Code)
	}
}

// A hold that can't be read is an error, never off.
func TestGlobalHoldEndpointError(t *testing.T) {
	e := newTestEnv(t)
	cookie := e.signIn(t, "user@example.com", false, false)
	if _, err := e.db.DB().Exec("DROP TABLE settings"); err != nil {
		t.Fatal(err)
	}
	rec := e.do(t, http.MethodGet, "/api/hold", nil, cookie, "")
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != "could not read the global hold\n" {
		t.Fatalf("%d %q", rec.Code, rec.Body)
	}
}
