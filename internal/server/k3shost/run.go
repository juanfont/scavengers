package k3shost

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/extract"
	"github.com/juanfont/scavengers/internal/server/authz"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/rs/zerolog/log"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	// RestartDelay is how long a k3s that exited waits before it starts again.
	RestartDelay = 5 * time.Second
	// StopGrace is how long k3s has after SIGTERM before SIGKILL.
	StopGrace = 30 * time.Second
	// ReadyTimeout bounds the wait for the server node to be Ready.
	ReadyTimeout = 3 * time.Minute
)

// ServerArgs are the arguments of k3s server. authzConfig is the path of the
// API server's authorization config.
func ServerArgs(authzConfig string) []string {
	return []string{
		"server",
		"--flannel-backend=none",
		"--advertise-address=" + VIP,
		"--tls-san=" + VIP,
		"--bind-address=" + VIP,
		"--kube-controller-manager-arg=allocate-node-cidrs=false",
		"--cluster-cidr=" + enrol.ClusterCIDR.String(),
		"--disable", "traefik",
		"--disable", "metrics-server",
		"--disable", "servicelb",
		"--kube-apiserver-arg=authorization-config=" + authzConfig,
	}
}

// Server runs k3s and starts it again when it exits.
type Server struct {
	Binary string
	Args   []string
	// LogPath gets k3s's output, appended.
	LogPath      string
	RestartDelay time.Duration
	StopGrace    time.Duration
}

// Run runs k3s until ctx ends, then sends it SIGTERM and, after StopGrace,
// SIGKILL. It returns once k3s has exited. A k3s that exits on its own is
// logged and started again after RestartDelay.
func (s *Server) Run(ctx context.Context) error {
	logFile, err := os.OpenFile(s.LogPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logFile.Close()
	for {
		cmd := exec.Command(s.Binary, s.Args...)
		cmd.Stdout, cmd.Stderr = logFile, logFile
		// k3s must not outlive a scav-server that dies without stopping it,
		// or the next one would find the ports taken.
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
		if err := cmd.Start(); err != nil {
			log.Error().Err(err).Dur("restart_in", s.RestartDelay).Msg("Starting k3s")
		} else {
			log.Info().Int("pid", cmd.Process.Pid).Str("log", s.LogPath).Msg("k3s started")
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case err := <-done:
				log.Error().Err(err).Dur("restart_in", s.RestartDelay).Msg("k3s exited")
			case <-ctx.Done():
				s.stop(cmd, done)
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(s.RestartDelay):
		}
	}
}

func (s *Server) stop(cmd *exec.Cmd, done <-chan error) {
	log.Info().Dur("grace", s.StopGrace).Msg("Stopping k3s")
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
		log.Info().Msg("k3s stopped")
		return
	case <-time.After(s.StopGrace):
	}
	log.Warn().Msg("k3s did not stop after SIGTERM, killing it")
	_ = cmd.Process.Kill()
	<-done
}

// anyReady reports whether one of nodes has condition Ready True.
func anyReady(nodes []corev1.Node) bool {
	for _, n := range nodes {
		for _, c := range n.Status.Conditions {
			if c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue {
				return true
			}
		}
	}
	return false
}

// serverReady asks the API server whether a control plane node is Ready.
func serverReady(ctx context.Context, kubeconfig string) error {
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return err
	}
	cfg.Timeout = 5 * time.Second
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	nodes, err := kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{LabelSelector: "node-role.kubernetes.io/control-plane"})
	if err != nil {
		return err
	}
	if !anyReady(nodes.Items) {
		return errors.New("no server node is Ready")
	}
	return nil
}

// WaitReady waits until the k3s server's node is Ready.
func WaitReady(ctx context.Context, kubeconfig string, timeout time.Duration) error {
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		last := serverReady(wctx, kubeconfig)
		if last == nil {
			return nil
		}
		select {
		case <-wctx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("k3s server node not Ready after %v: %w", timeout, last)
		case <-time.After(time.Second):
		}
	}
}

// Config is what Start needs.
type Config struct {
	// DataDir holds bin, authz and k3s.log.
	DataDir string
	// Binary is the k3s to run when the build carries none.
	Binary      string
	PodCIDR     netip.Prefix
	AuthzListen string
	Kubeconfig  string
}

// Managed is a k3s server that Start set up and runs.
type Managed struct {
	// Binary is the k3s that runs, for k3s token.
	Binary string
	stop   context.CancelFunc
	done   chan struct{}
}

// Stop stops k3s and waits for it to exit.
func (m *Managed) Stop() {
	m.stop()
	<-m.done
}

// Start sets up the host, writes the authorization files, puts the k3s this
// build carries on disk, starts k3s server and waits for its node Ready. k3s
// runs until Stop, not until ctx ends, so it outlives the components that use
// it.
func Start(ctx context.Context, c Config) (*Managed, error) {
	host := &Host{Runner: ExecRunner{}, PodCIDR: c.PodCIDR}
	if err := host.Setup(ctx); err != nil {
		return nil, err
	}
	authzDir := filepath.Join(c.DataDir, "authz")
	kubePath := filepath.Join(authzDir, "authz-kubeconfig.yaml")
	authzPath := filepath.Join(authzDir, "authz.yaml")
	authzYAML, kubeYAML := authz.K3sFiles(c.AuthzListen, kubePath)
	for path, data := range map[string][]byte{authzPath: authzYAML, kubePath: kubeYAML} {
		if err := WriteFile(path, data, 0o644); err != nil {
			return nil, fmt.Errorf("authorization config: %w", err)
		}
	}
	binary := c.Binary
	if f, ok := bundle.K3s(); ok {
		if c.Binary != "" {
			log.Warn().Str("binary", c.Binary).Msg("k3s.binary is ignored, this build carries its own k3s")
		}
		var err error
		if binary, err = extract.Install(filepath.Join(c.DataDir, "bin"), f); err != nil {
			return nil, fmt.Errorf("k3s: %w", err)
		}
	}
	if binary == "" {
		return nil, errors.New("this build carries no k3s, set k3s.binary")
	}

	srv := &Server{
		Binary:       binary,
		Args:         ServerArgs(authzPath),
		LogPath:      filepath.Join(c.DataDir, "k3s.log"),
		RestartDelay: RestartDelay,
		StopGrace:    StopGrace,
	}
	runCtx, stop := context.WithCancel(context.Background())
	m := &Managed{Binary: binary, stop: stop, done: make(chan struct{})}
	go func() {
		defer close(m.done)
		if err := srv.Run(runCtx); err != nil {
			log.Error().Err(err).Msg("Running k3s")
		}
	}()
	log.Info().Str("binary", binary).Msg("Waiting for the k3s server node")
	if err := WaitReady(ctx, c.Kubeconfig, ReadyTimeout); err != nil {
		m.Stop()
		return nil, err
	}
	log.Info().Msg("k3s server node Ready")
	return m, nil
}
