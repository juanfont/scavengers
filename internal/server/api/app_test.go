package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/mux"

	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/types"
)

// fakeIssuer serves just enough OIDC discovery for NewApp to start.
func fakeIssuer(t *testing.T) string {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q}`,
			srv.URL, srv.URL+"/auth", srv.URL+"/token", srv.URL+"/keys")
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestHealth(t *testing.T) {
	db, err := database.New(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	cfg := &types.Config{
		AdvertiseURL:     "http://localhost:8080",
		AdminModeTimeout: 30 * time.Minute,
		Session: types.SessionConfig{
			AuthenticationKey: "0123456789abcdef0123456789abcdef",
			EncryptionKey:     "fedcba9876543210fedcba9876543210",
			CookieName:        "scav_test",
			CookieExpiry:      time.Hour,
		},
		OIDC: types.OIDCConfig{Issuer: fakeIssuer(t), ClientID: "id", ClientSecret: "secret"},
	}

	router := mux.NewRouter()
	if _, err := NewApp(context.Background(), cfg, db, nil, enrol.New(db.DB(), enrol.Config{}), router); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/health = %d, body %q", rec.Code, rec.Body.String())
	}
}
