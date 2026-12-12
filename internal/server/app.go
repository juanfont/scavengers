package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/gorilla/mux"
	"github.com/juanfont/scavengers/internal/joinproto"
	"github.com/juanfont/scavengers/internal/server/agentapi"
	"github.com/juanfont/scavengers/internal/server/api"
	"github.com/juanfont/scavengers/internal/server/authz"
	"github.com/juanfont/scavengers/internal/server/controller"
	"github.com/juanfont/scavengers/internal/server/database"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/juanfont/scavengers/internal/server/frontend"
	"github.com/juanfont/scavengers/internal/server/k3s"
	"github.com/juanfont/scavengers/internal/server/k3shost"
	"github.com/juanfont/scavengers/internal/server/k8sproxy"
	"github.com/juanfont/scavengers/internal/server/middleware"
	"github.com/juanfont/scavengers/internal/server/tailnet"
	"github.com/juanfont/scavengers/internal/server/tasks"
	"github.com/juanfont/scavengers/internal/server/types"
	"github.com/juanfont/scavengers/web"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog/log"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// shutdownTimeout bounds the portal's graceful shutdown.
const shutdownTimeout = 10 * time.Second

// Deps are what serve takes from the host's k3s. New builds them from the
// config; tests pass fakes to NewWithDeps.
type Deps struct {
	// K3s runs the k3s binary, for bootstrap tokens.
	K3s k3s.Runner
	// Kube is the client of the k3s API server, for the binder, retirement and
	// the controller.
	Kube kubernetes.Interface
	// Dynamic is a client of the same API server, for the Kueue objects.
	Dynamic dynamic.Interface
	// ProxyTransport reaches the API server for the /k8s/ proxy. It trusts the
	// API server's CA and presents no client certificate.
	ProxyTransport http.RoundTripper
}

// App is scav-server serve: the database, the embedded Headscale, the server's
// tailnet node and its agent API, the binder, the controller, the retirer and
// the portal, in one process.
type App struct {
	config     *types.Config
	deps       Deps
	db         *database.Database
	taskClient *tasks.Client

	tailnet  *tailnet.Tailnet
	serverIP netip.Addr
	// status holds the agents' last reports.
	status *agentapi.Status
	// stopHeadscale ends Headscale's own context. Tests use it to kill it.
	stopHeadscale context.CancelFunc
	ready         chan struct{}
}

// k3sRestConfig reads kubeconfig and raises client-go's rate limit to a
// controller's. The default, 5 requests a second with a burst of 10, is used
// up by the controller's steady lists, and a quota change then waits seconds
// for its own requests.
func k3sRestConfig(kubeconfig string) (*rest.Config, error) {
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("reading k3s kubeconfig: %w", err)
	}
	cfg.QPS, cfg.Burst = 50, 100
	return cfg, nil
}

// New opens the database and builds the k3s client from k3s.kubeconfig.
func New(config *types.Config) (*App, error) {
	restConfig, err := k3sRestConfig(config.K3s.Kubeconfig)
	if err != nil {
		return nil, err
	}
	kube, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, fmt.Errorf("k3s client: %w", err)
	}
	dyn, err := dynamic.NewForConfig(restConfig)
	if err != nil {
		return nil, fmt.Errorf("k3s dynamic client: %w", err)
	}
	rt, err := k8sproxy.UpstreamTransport(config.K3s.Kubeconfig)
	if err != nil {
		return nil, err
	}
	return NewWithDeps(config, Deps{K3s: k3s.ExecRunner{Binary: config.K3s.Binary}, Kube: kube, Dynamic: dyn, ProxyTransport: rt})
}

// Serve runs the server until ctx ends. With k3s.managed it first sets up the
// host and starts k3s, and stops k3s after everything else has stopped.
func Serve(ctx context.Context, config *types.Config) error {
	if config.K3s.Managed {
		k, err := k3shost.Start(ctx, k3shost.Config{
			DataDir:     config.DataDir,
			Binary:      config.K3s.Binary,
			PodCIDR:     config.K3s.ServerPodCIDR,
			AuthzListen: config.K3s.AuthzListen,
			Kubeconfig:  config.K3s.Kubeconfig,
		})
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		defer k.Stop()
		config.K3s.Binary = k.Binary
	}
	app, err := New(config)
	if err != nil {
		return err
	}
	if config.K3s.Managed {
		// A failed apply stops the server, so a half set up cluster is
		// never served.
		if err := k3s.ApplyManifests(ctx, app.deps.Kube, app.deps.Dynamic); err != nil {
			app.closeStores()
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("applying Kueue and the device plugin: %w", err)
		}
	}
	return app.Run(ctx)
}

// NewWithDeps opens the database. Run starts everything else.
func NewWithDeps(config *types.Config, deps Deps) (*App, error) {
	if deps.K3s == nil || deps.Kube == nil || deps.Dynamic == nil {
		return nil, errors.New("serve needs a k3s runner and k3s clients")
	}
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
		deps:       deps,
		db:         db,
		taskClient: taskClient,
		ready:      make(chan struct{}),
	}, nil
}

// Ready is closed once every component is up and the portal listens.
func (a *App) Ready() <-chan struct{} { return a.ready }

// ServerTailnetIP is the server node's tailnet address. It is valid once Ready
// is closed.
func (a *App) ServerTailnetIP() netip.Addr { return a.serverIP }

// Run starts Headscale, the server's tailnet node, enrolment, the agent API, the
// binder, the controller, the retirer and the portal, in that order, and runs
// them until ctx ends or one of them stops. It returns nil after ctx ends and an
// error when a component stopped on its own, so the process exits and its
// supervisor restarts it. Run closes everything it started, the database
// included, before it returns. An App runs once.
func (a *App) Run(ctx context.Context) (err error) {
	defer a.closeStores()

	// A certificate that does not load stops serve before anything starts.
	var portalTLS *tls.Config
	if a.config.Portal.TLSCert != "" {
		cert, err := tls.LoadX509KeyPair(a.config.Portal.TLSCert, a.config.Portal.TLSKey)
		if err != nil {
			return fmt.Errorf("portal TLS: %w", err)
		}
		portalTLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

	hsCtx, stopHeadscale := context.WithCancel(ctx)
	defer stopHeadscale()
	a.stopHeadscale = stopHeadscale
	tn, err := tailnet.Start(hsCtx, tailnet.Config{
		ServerURL:      a.config.Tailnet.ServerURL,
		ListenAddr:     a.config.Tailnet.ListenAddr,
		DataDir:        a.config.Tailnet.DataDir,
		TLSCertFile:    a.config.Tailnet.TLSCert,
		TLSKeyFile:     a.config.Tailnet.TLSKey,
		STUNAddr:       a.config.Tailnet.STUNAddr,
		ServerNodePort: a.config.Tailnet.NodePort,
	})
	if err != nil {
		return fmt.Errorf("starting headscale: %w", err)
	}
	a.tailnet = tn
	defer func() {
		// After a clean shutdown Headscale reports why its context ended. That
		// is not a failure.
		if closeErr := tn.Close(); closeErr != nil && err == nil && ctx.Err() == nil {
			err = closeErr
		}
	}()
	log.Info().Str("addr", a.config.Tailnet.ListenAddr).Msg("Headscale started")

	ip, err := tn.ServeAPI(ctx, a.config.K3s.APIUpstream)
	if err != nil {
		return fmt.Errorf("starting the server tailnet node: %w", err)
	}
	a.serverIP = ip
	log.Info().Str("ip", ip.String()).Str("upstream", a.config.K3s.APIUpstream).Msg("Server tailnet node up")

	tokens := &k3s.Tokens{Runner: a.deps.K3s}
	store := enrol.New(a.db.DB(), enrol.Config{
		Keys:            tn,
		Bootstrap:       tokens,
		ServerTailnetIP: ip.String(),
		ControlURL:      a.config.Tailnet.ServerURL,
		Nodes:           &k3s.Nodes{Client: a.deps.Kube},
		Tailnet:         tn,
		Tokens:          tokens,
		Classes:         a.config.Classes,
		Teams:           a.config.TeamNames(),
		PodMaxPIDs:      a.config.Node.PodMaxPIDs,
		Reserve:         joinproto.Reserve{CPU: a.config.Node.Reserve.CPU, Memory: a.config.Node.Reserve.Memory},
	})
	binder := &k3s.Binder{Client: a.deps.Kube, Store: store, Tokens: tokens}
	retirer := &enrol.Retirer{Store: store}
	a.status = agentapi.NewStatus()
	ctrl := &controller.Controller{
		Kube:           a.deps.Kube,
		Dynamic:        a.deps.Dynamic,
		Store:          store,
		Reports:        a.status,
		Teams:          a.config.Teams,
		Classes:        a.config.Classes,
		RuntimeHandler: a.config.K3s.RuntimeHandler,
		EgressCIDRs:    a.config.Tenant.EgressCIDRs,
		Slots:          a.config.Slots,
		// The global hold lives in the database, so it outlasts a restart.
		HoldFunc: store.GlobalHold,
	}
	rel, err := agentapi.CarriedRelease(a.config.AgentRelease)
	if err != nil {
		return fmt.Errorf("agent release: %w", err)
	}
	if rel != nil {
		log.Info().Str("version", rel.Version).Msg("Carrying scav for agents to update to")
	}
	agentAPI := agentapi.Handler(store, a.status, controller.Answers(store, a.deps.Kube, rel),
		controller.OnReclaim(a.deps.Kube, a.deps.Dynamic, a.config.TeamNames()), rel)

	router := mux.NewRouter()
	apiApp, err := a.routes(ctx, router, store)
	if err != nil {
		return err
	}
	apiApp.OnApprove(binder.Kick)
	apiApp.SetViews(ctrl.Views)
	apiApp.SetRelease(rel)

	ln, err := net.Listen("tcp", a.config.ListenAddr)
	if err != nil {
		return fmt.Errorf("portal: %w", err)
	}
	if portalTLS != nil {
		ln = tls.NewListener(ln, portalTLS)
	} else {
		log.Warn().Msg("The portal serves plain HTTP. scav join needs HTTPS: set portal.tls_cert and portal.tls_key, or put a TLS proxy in front")
	}
	srv := &http.Server{Handler: router, ReadHeaderTimeout: 10 * time.Second}

	authzLn, err := net.Listen("tcp", a.config.K3s.AuthzListen)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("authorization webhook: %w", err)
	}
	authzSrv := &http.Server{Handler: authz.Handler(store, log.Logger), ReadHeaderTimeout: 5 * time.Second}

	g := newGroup(ctx)
	g.Go("headscale", func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return nil
		case <-tn.Done():
			return stopped(tn.Err())
		}
	})
	g.Go("server tailnet node", func(ctx context.Context) error {
		select {
		case <-ctx.Done():
			return nil
		case <-tn.APIDone():
			return stopped(nil)
		}
	})
	g.Go("agent API", func(ctx context.Context) error {
		return tn.ServeAgentAPI(ctx, agentAPI)
	})
	g.Go("binder", binder.Run)
	g.Go("controller", ctrl.Run)
	g.Go("retirer", func(ctx context.Context) error {
		retirer.Run(ctx)
		return nil
	})
	g.Go("portal", func(ctx context.Context) error {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	})
	g.Go("portal shutdown", func(ctx context.Context) error {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			log.Error().Err(err).Msg("Shutting down the portal")
		}
		return nil
	})

	g.Go("authorization webhook", func(ctx context.Context) error {
		if err := authzSrv.Serve(authzLn); !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	})
	g.Go("authorization webhook shutdown", func(ctx context.Context) error {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := authzSrv.Shutdown(sctx); err != nil {
			log.Error().Err(err).Msg("Shutting down the authorization webhook")
		}
		return nil
	})

	log.Info().Str("addr", authzLn.Addr().String()).Msg("Authorization webhook listening")
	log.Info().Str("addr", ln.Addr().String()).Bool("tls", portalTLS != nil).Msg("Portal listening")
	close(a.ready)

	if err := g.Wait(); err != nil {
		log.Error().Err(err).Msg("A component stopped. Shutting down")
		return err
	}
	log.Info().Msg("Shutting down")
	return nil
}

// stopped is the error of a component that stopped on its own.
func stopped(err error) error {
	if err == nil {
		return errors.New("stopped")
	}
	return err
}

// routes sets up the portal: metrics, the API and the frontend.
func (a *App) routes(ctx context.Context, router *mux.Router, store *enrol.Store) (*api.App, error) {
	router.Use(middleware.Metrics())
	router.Use(middleware.Logging(log.Logger))
	router.Use(middleware.Recovery())
	router.Use(middleware.NoFrames())

	router.Handle("/metrics", promhttp.Handler())

	apiApp, err := api.NewApp(ctx, a.config, a.db, a.taskClient, store, router)
	if err != nil {
		return nil, err
	}

	// Signing in makes nobody an admin. While there is none, say how to get one.
	if admins, err := a.db.CountAdminUsers(ctx); err != nil {
		log.Error().Err(err).Msg("Checking for an admin")
	} else if admins == 0 {
		log.Warn().Msg("No admin yet. Sign in once, then run: scav-server make-admin <email>")
	}

	if err := a.mountProxy(ctx, router); err != nil {
		return nil, err
	}

	frontend.Setup(router, web.FS, "dist")
	return apiApp, nil
}

// mountProxy serves the Kubernetes API proxy at /k8s/. It is registered
// before the frontend's fallback and has no session or CSRF check, since it
// verifies the bearer token itself.
func (a *App) mountProxy(ctx context.Context, router *mux.Router) error {
	verifier, err := k8sproxy.NewOIDCVerifier(ctx, a.config.OIDC.Issuer, a.config.OIDC.CLIClientID, a.config.OIDC.GroupsClaim)
	if err != nil {
		return err
	}
	// Without a transport, as in tests with fake clients, the proxy trusts only
	// the system roots, so it cannot reach a k3s API server.
	rt := a.deps.ProxyTransport
	if rt == nil {
		log.Warn().Msg("No API server transport for the proxy. Using the system roots")
		rt = http.DefaultTransport
	}
	upstream := &url.URL{Scheme: "https", Host: a.config.K3s.APIUpstream}
	tokens := k8sproxy.NewSATokenSource(a.deps.Kube, "kube-system", "scav-proxy", time.Hour)
	teams := func() []types.Team { return a.config.Teams }
	router.PathPrefix(k8sproxy.Prefix + "/").Handler(k8sproxy.New(upstream, rt, verifier, tokens, teams, log.Logger))
	return nil
}

// closeStores closes the task client and the database.
func (a *App) closeStores() {
	if a.taskClient != nil {
		if err := a.taskClient.Close(); err != nil {
			log.Error().Err(err).Msg("Closing task client")
		}
	}
	if err := a.db.Close(); err != nil {
		log.Error().Err(err).Msg("Closing database")
	}
}

// group runs components bound to one context. The first to stop while the
// context is live cancels it for all; Wait returns that component's error.
type group struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	once   sync.Once
	err    error
}

func newGroup(ctx context.Context) *group {
	ctx, cancel := context.WithCancel(ctx)
	return &group{ctx: ctx, cancel: cancel}
}

// Go runs fn. fn must return once its context ends; returning before that, with
// or without an error, counts as the component failing.
func (g *group) Go(name string, fn func(context.Context) error) {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		err := fn(g.ctx)
		if g.ctx.Err() != nil {
			if err != nil {
				log.Debug().Err(err).Str("component", name).Msg("Stopped during shutdown")
			}
			return
		}
		if err == nil {
			err = errors.New("stopped")
		}
		g.once.Do(func() {
			g.err = fmt.Errorf("%s: %w", name, err)
			g.cancel()
		})
	}()
}

// Wait waits for every component and returns the first failure, nil when the
// context ended first.
func (g *group) Wait() error {
	g.wg.Wait()
	g.cancel()
	return g.err
}
