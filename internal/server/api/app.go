package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/admin"
	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/auth"
	"github.com/juanfont/scavengers/internal/server/clientip"
	"github.com/juanfont/scavengers/internal/server/controller"
	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/tasks"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/michaeljs1990/sqlitestore"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

type App struct {
	config       *types.Config
	db           *database.Database
	oidcProvider *auth.OIDCProvider
	router       *mux.Router

	sessionStore      *sessionStore
	sessionMiddleware *auth.SessionMiddleware
	oidcHandlers      *auth.OIDCHandlers
	adminHandlers     *admin.Handlers
	adminAPIHandlers  *admin.AdminAPIHandlers
	healthHandler     *admin.HealthHandler
	taskClient        *tasks.Client
	enrol             *enrol.Store
	enrolLimiter      *rateLimiter
	leaveLimiter      *rateLimiter
	releaseLimiter    *rateLimiter
	// releaseSlots holds one token per binary being sent.
	releaseSlots chan struct{}
	onApprove    func()
	// release is the scav served to the CLI, nil if there is none.
	release *agentapi.Release
	// views returns the controller's last view of each machine.
	views func() map[string]controller.View

	logger zerolog.Logger
}

// NewApp sets up the API on router. enrolStore must not be nil; it answers
// enrolments with ErrNotReady until it has a tailnet and k3s.
func NewApp(ctx context.Context, config *types.Config, database *database.Database, taskClient *tasks.Client, enrolStore *enrol.Store, router *mux.Router) (*App, error) {
	// Resolve the client address once per request, believing X-Forwarded-For only
	// from trusted_proxies. Audit records read it through clientip.FromRequest.
	clientIP, err := clientip.NewClientIP(config.TrustedProxies)
	if err != nil {
		return nil, err
	}
	router.Use(clientIP.Middleware)

	// Setup OIDC provider
	oidcProvider, err := auth.NewOIDCProvider(ctx, auth.OIDCProviderConfig{
		ServerURL: config.AdvertiseURL,
		OIDCConfig: types.OIDCConfig{
			Issuer:       config.OIDC.Issuer,
			ClientID:     config.OIDC.ClientID,
			ClientSecret: config.OIDC.ClientSecret,
			Scopes:       config.OIDC.Scopes,
		},
	})
	if err != nil {
		return nil, err
	}

	// Setup session store
	sqlStore, err := sqlitestore.NewSqliteStoreFromConnection(
		database.DB().DB,
		"sessions",
		"/",
		int(config.Session.CookieExpiry.Seconds()),
		[]byte(config.Session.AuthenticationKey),
		[]byte(config.Session.EncryptionKey),
	)
	if err != nil {
		return nil, err
	}

	sessionStore := &sessionStore{sqlStore}
	sessionStore.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   int(config.Session.CookieExpiry.Seconds()),
		HttpOnly: true,
		// Secure whenever browsers reach the portal over HTTPS, itself or
		// through a proxy.
		Secure:   (config.Portal.TLSCert != "" && config.Portal.TLSKey != "") || strings.HasPrefix(config.AdvertiseURL, "https://"),
		SameSite: http.SameSiteLaxMode,
	}

	app := &App{
		config:         config,
		db:             database,
		oidcProvider:   oidcProvider,
		sessionStore:   sessionStore,
		router:         router,
		taskClient:     taskClient,
		enrol:          enrolStore,
		enrolLimiter:   newRateLimiter(enrolRateLimit, time.Minute, enrolRateKeys),
		leaveLimiter:   newRateLimiter(enrolRateLimit, time.Minute, enrolRateKeys),
		releaseLimiter: newReleaseLimiter(),
		releaseSlots:   make(chan struct{}, releaseConcurrent),
		logger:         log.Logger,
	}

	// Setup session middleware
	app.sessionMiddleware = auth.NewSessionMiddleware(
		sessionStore,
		config.Session.CookieName,
		database,
		database,
		config.AdminModeTimeout,
	)

	// Setup OIDC handlers
	app.oidcHandlers = auth.NewOIDCHandlers(
		oidcProvider,
		sessionStore,
		config.Session.CookieName,
		database,
		database,
	)

	// Setup admin handlers
	app.adminHandlers = admin.NewHandlers(
		sessionStore,
		config.Session.CookieName,
		database,
		database,
		config.AdminModeTimeout,
	)

	// Setup admin API handlers
	app.adminAPIHandlers = admin.NewAdminAPIHandlers(database, database)

	// Setup health handler
	app.healthHandler = admin.NewHealthHandler(database)

	// Register routes
	app.registerRoutes()

	return app, nil
}

// sessionStore gives each new session every cookie option of the store.
// sqlitestore copies only Path and MaxAge, which drops HttpOnly, Secure and
// SameSite.
type sessionStore struct{ *sqlitestore.SqliteStore }

func (s *sessionStore) Get(r *http.Request, name string) (*sessions.Session, error) {
	return sessions.GetRegistry(r).Get(s, name)
}

func (s *sessionStore) New(r *http.Request, name string) (*sessions.Session, error) {
	sess, err := s.SqliteStore.New(r, name)
	if sess != nil {
		opts := *s.Options
		sess.Options = &opts
	}
	return sess, err
}

func (a *App) registerRoutes() {
	// Health check (no auth required)
	a.router.HandleFunc("/api/health", a.healthHandler.ServeHTTP).Methods("GET")

	// Auth routes
	a.router.HandleFunc(a.oidcProvider.CallbackPath(), a.oidcHandlers.CallbackHandler)
	a.router.HandleFunc("/api/auth/login", a.oidcHandlers.LoginHandler)
	a.router.HandleFunc("/api/auth/logout", a.oidcHandlers.LogoutHandler).Methods("POST")
	a.router.HandleFunc("/api/auth/session", a.oidcHandlers.SessionCheckHandler).Methods("GET")

	// Admin mode routes
	a.router.HandleFunc("/api/admin/mode/status",
		a.sessionMiddleware.RequireAuth(a.adminHandlers.AdminModeStatusHandler)).Methods("GET")
	a.router.HandleFunc("/api/admin/mode/enable",
		a.sessionMiddleware.RequireAuth(
			a.sessionMiddleware.RequireAdmin(a.adminHandlers.AdminModeEnableHandler))).Methods("POST")
	a.router.HandleFunc("/api/admin/mode/disable",
		a.sessionMiddleware.RequireAuth(
			a.sessionMiddleware.RequireAdmin(a.adminHandlers.AdminModeDisableHandler))).Methods("POST")

	// Impersonation routes
	a.router.HandleFunc("/api/admin/impersonate/start",
		a.sessionMiddleware.RequireAuth(
			a.sessionMiddleware.RequireAdminMode(a.adminHandlers.ImpersonationStartHandler))).Methods("POST")
	a.router.HandleFunc("/api/admin/impersonate/stop",
		a.sessionMiddleware.RequireAuth(a.adminHandlers.ImpersonationStopHandler)).Methods("POST")
	a.router.HandleFunc("/api/admin/impersonate/status",
		a.sessionMiddleware.RequireAuth(a.adminHandlers.ImpersonationStatusHandler)).Methods("GET")

	// Admin API routes (stats BEFORE {id} to avoid mux collision)
	a.router.HandleFunc("/api/admin/users/stats",
		a.sessionMiddleware.RequireAuth(
			a.sessionMiddleware.RequireAdminMode(a.adminAPIHandlers.GetUserStatsHandler))).Methods("GET")
	a.router.HandleFunc("/api/admin/users",
		a.sessionMiddleware.RequireAuth(
			a.sessionMiddleware.RequireAdminMode(a.adminAPIHandlers.ListUsersHandler))).Methods("GET")
	a.router.HandleFunc("/api/admin/users/{id}",
		a.sessionMiddleware.RequireAuth(
			a.sessionMiddleware.RequireAdminMode(a.adminAPIHandlers.GetUserHandler))).Methods("GET")
	a.router.HandleFunc("/api/admin/users/{id}",
		a.sessionMiddleware.RequireAuth(
			a.sessionMiddleware.RequireAdminMode(a.adminAPIHandlers.UpdateUserHandler))).Methods("PATCH")

	a.router.HandleFunc("/api/admin/audit-logs/stats",
		a.sessionMiddleware.RequireAuth(
			a.sessionMiddleware.RequireAdminMode(a.adminAPIHandlers.GetAuditLogStatsHandler))).Methods("GET")
	a.router.HandleFunc("/api/admin/audit-logs",
		a.sessionMiddleware.RequireAuth(
			a.sessionMiddleware.RequireAdminMode(a.adminAPIHandlers.ListAuditLogsHandler))).Methods("GET")

	// Task routes
	a.router.HandleFunc("/api/admin/tasks/dummy",
		a.sessionMiddleware.RequireAuth(
			a.sessionMiddleware.RequireAdminMode(a.TasksDummyHandler))).Methods("POST")

	// Machines, enrolment and leaving. /api/enrol needs no session: the join token is the
	// credential, and the handler rate limits by client address.
	a.router.HandleFunc("/api/machines",
		a.sessionMiddleware.RequireAuth(a.ListMachinesHandler)).Methods("GET")
	a.router.HandleFunc("/api/hold",
		a.sessionMiddleware.RequireAuth(a.GlobalHoldHandler)).Methods("GET")
	a.router.HandleFunc("/api/machines",
		a.sessionMiddleware.RequireAuth(a.CreateMachineHandler)).Methods("POST")
	a.router.HandleFunc("/api/teams",
		a.sessionMiddleware.RequireAuth(a.TeamsHandler)).Methods("GET")
	a.router.HandleFunc("/api/machines/{id}/approve",
		a.sessionMiddleware.RequireAuth(a.ApproveMachineHandler)).Methods("POST")
	a.router.HandleFunc("/api/machines/{id}/token",
		a.sessionMiddleware.RequireAuth(a.MachineTokenHandler)).Methods("POST")
	a.router.HandleFunc("/api/machines/{id}/retire",
		a.sessionMiddleware.RequireAuth(a.RetireMachineHandler)).Methods("POST")
	a.router.HandleFunc("/api/machines/{id}/hold",
		a.sessionMiddleware.RequireAuth(a.HoldMachineHandler)).Methods("POST")
	a.router.HandleFunc("/api/machines/{id}/release",
		a.sessionMiddleware.RequireAuth(a.ReleaseMachineHandler)).Methods("POST")
	a.router.HandleFunc("/api/machines/{id}/update",
		a.sessionMiddleware.RequireAuth(a.UpdateMachineHandler)).Methods("POST")
	a.router.HandleFunc("/api/machines/update",
		a.sessionMiddleware.RequireAuth(a.UpdateAllMachinesHandler)).Methods("POST")
	a.router.HandleFunc(joinproto.CLIConfigPath, a.CLIConfigHandler).Methods("GET")
	a.router.HandleFunc(joinproto.CLIReleasePath, a.CLIReleaseHandler).Methods("GET")
	a.router.HandleFunc(joinproto.CLIReleasePath+".sig", a.CLIReleaseHandler).Methods("GET")
	a.router.HandleFunc("/api/enrol", a.EnrolHandler).Methods("POST")
	// /api/leave needs no session either: it must be signed by the key of the
	// incarnation it names, and it is rate limited like /api/enrol.
	a.router.HandleFunc("/api/leave", a.LeaveHandler).Methods("POST")

	// Add your application-specific routes here
	// Example:
	// a.router.HandleFunc("/api/items", a.sessionMiddleware.RequireAuth(a.GetItemsHandler)).Methods("GET")
}
