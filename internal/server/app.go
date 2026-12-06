package server

import (
	"context"
	"net/http"
	"time"

	"github.com/gorilla/mux"
	"github.com/juanfont/scavengers/internal/server/api"
	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/frontend"
	"github.com/juanfont/scavengers/internal/server/middleware"
	"github.com/juanfont/scavengers/internal/server/tasks"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/juanfont/scavengers/web"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog/log"
)

type App struct {
	config     *types.Config
	db         *database.Database
	taskClient *tasks.Client
	server     *http.Server
}

func New(config *types.Config) (*App, error) {
	db, err := database.New(config.Database.Path)
	if err != nil {
		return nil, err
	}

	var taskClient *tasks.Client
	if config.Tasks.Enabled {
		taskClient = tasks.NewClient(
			config.Redis.Addr,
			config.Redis.Password,
			config.Redis.DB,
		)
	}

	return &App{
		config:     config,
		db:         db,
		taskClient: taskClient,
	}, nil
}

func (a *App) Shutdown(ctx context.Context) error {
	var err error

	if a.server != nil {
		log.Info().Msg("Shutting down HTTP server")
		if shutdownErr := a.server.Shutdown(ctx); shutdownErr != nil {
			log.Error().Err(shutdownErr).Msg("Error during HTTP server shutdown")
			err = shutdownErr
		}
	}

	if a.taskClient != nil {
		log.Info().Msg("Closing task client")
		if closeErr := a.taskClient.Close(); closeErr != nil {
			log.Error().Err(closeErr).Msg("Error closing task client")
			if err == nil {
				err = closeErr
			}
		}
	}

	if a.db != nil {
		log.Info().Msg("Closing database connection")
		if closeErr := a.db.Close(); closeErr != nil {
			log.Error().Err(closeErr).Msg("Error closing database")
			if err == nil {
				err = closeErr
			}
		}
	}

	return err
}

func (a *App) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return a.Shutdown(ctx)
}

func (a *App) Serve() error {
	router := mux.NewRouter()

	// Apply middleware
	router.Use(middleware.Metrics())
	router.Use(middleware.Logging(log.Logger))
	router.Use(middleware.Recovery())
	router.Use(middleware.NoFrames())

	// Metrics endpoint
	router.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		promhttp.Handler().ServeHTTP(w, r)
	})

	// Setup API routes
	ctx := context.Background()
	// Enrolment answers 503 until the tailnet and k3s are wired in.
	enrolStore := enrol.New(a.db.DB(), enrol.Config{})
	if _, err := api.NewApp(ctx, a.config, a.db, a.taskClient, enrolStore, router); err != nil {
		return err
	}

	// Signing in makes nobody an admin. While there is none, say how to get one.
	if admins, err := a.db.CountAdminUsers(ctx); err != nil {
		log.Error().Err(err).Msg("Checking for an admin")
	} else if admins == 0 {
		log.Warn().Msg("No admin yet. Sign in once, then run: scav-server make-admin <email>")
	}

	// Serve frontend
	frontend.Setup(router, web.FS, "dist")

	// Create HTTP server
	a.server = &http.Server{
		Addr:    a.config.ListenAddr,
		Handler: router,
	}

	log.Info().
		Str("addr", a.config.ListenAddr).
		Msg("Server starting")

	return a.server.ListenAndServe()
}
