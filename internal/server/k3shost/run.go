package k3shost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/extract"
	"github.com/juanfont/scavengers/internal/k3spki"
	"github.com/juanfont/scavengers/internal/server/authz"
	"github.com/juanfont/scavengers/internal/server/enrol"
	"github.com/rs/zerolog/log"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/util/retry"
)

const (
	// RestartDelay is how long a k3s that exited waits before it starts again.
	RestartDelay = 5 * time.Second
	// StopGrace is how long k3s has after SIGTERM before SIGKILL.
	StopGrace = 30 * time.Second
	// ReadyTimeout bounds the wait for the server node to be Ready.
	ReadyTimeout = 3 * time.Minute
	// ReissueBefore is how long before expiry a k3s certificate is
	// re-issued with a P-384 key. k3s renews one with a P-256 key at 120
	// days left, so this comes first.
	ReissueBefore = 150 * 24 * time.Hour
)

// ServerArgs are the arguments of k3s server. authzConfig is the path of the
// API server's authorization config, and kubeconfig where k3s writes the
// admin kubeconfig that serve reads.
func ServerArgs(authzConfig, kubeconfig string) []string {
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
		"--write-kubeconfig=" + kubeconfig,
	}
}

// Server runs k3s and starts it again when it exits.
type Server struct {
	Binary string
	Args   []string
	// Prepare, if set, runs before every start of k3s. While it fails k3s
	// does not start, and it is tried again after RestartDelay.
	Prepare func() error
	// Log gets k3s's output.
	Log          *os.File
	RestartDelay time.Duration
	StopGrace    time.Duration
}

// Run runs k3s until ctx ends, then sends it SIGTERM and, after StopGrace,
// SIGKILL. It returns once k3s has exited. A k3s that exits on its own is
// logged and started again after RestartDelay.
func (s *Server) Run(ctx context.Context) {
	for {
		if s.once(ctx) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.RestartDelay):
		}
	}
}

// once runs k3s until it exits, or until ctx ends and it is stopped. It
// reports whether ctx ended.
func (s *Server) once(ctx context.Context) bool {
	// k3s gets SIGTERM if scav-server dies, so the next one does not find
	// the ports taken. That signal follows the thread that started the
	// child, so the thread stays put until it exits.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if s.Prepare != nil {
		if err := s.Prepare(); err != nil {
			log.Error().Err(err).Dur("retry_in", s.RestartDelay).Msg("Not starting k3s")
			return false
		}
	}
	cmd := exec.Command(s.Binary, s.Args...)
	cmd.Stdout, cmd.Stderr = s.Log, s.Log
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if err := cmd.Start(); err != nil {
		log.Error().Err(err).Dur("restart_in", s.RestartDelay).Msg("Starting k3s")
		return false
	}
	log.Info().Int("pid", cmd.Process.Pid).Str("log", s.Log.Name()).Msg("k3s started")
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		log.Error().Err(err).Dur("restart_in", s.RestartDelay).Msg("k3s exited")
		return false
	case <-ctx.Done():
		s.stop(cmd, done)
		return true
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

// client is a k3s client from kubeconfig whose requests time out after 5 s.
func client(kubeconfig string) (kubernetes.Interface, error) {
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return nil, err
	}
	cfg.Timeout = 5 * time.Second
	return kubernetes.NewForConfig(cfg)
}

// serverReady asks the API server whether a control plane node is Ready.
func serverReady(ctx context.Context, kubeconfig string) error {
	kube, err := client(kubeconfig)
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

// openLog moves the last run's log to path.1, replacing an older one, and
// opens path afresh. The log holds at most two runs of serve.
func openLog(path string) (*os.File, error) {
	if err := os.Rename(path, path+".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
}

// Config is what Start needs.
type Config struct {
	// DataDir holds bin, authz and k3s.log.
	DataDir string
	// K3sDataDir is k3s's own data dir, default k3spki.DefaultDataDir.
	K3sDataDir string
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
	srv    *Server
	stop   context.CancelFunc
	done   chan struct{}
}

// run starts the supervisor in the background.
func (m *Managed) run() {
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.stop, m.done = stop, done
	go func() {
		defer close(done)
		m.srv.Run(ctx)
	}()
}

// halt stops k3s and waits for it to exit.
func (m *Managed) halt() {
	m.stop()
	<-m.done
}

// Stop stops k3s, waits for it to exit and closes its log.
func (m *Managed) Stop() {
	m.halt()
	m.srv.Log.Close()
}

// Start sets up the host, writes the authorization files, puts the k3s this
// build carries on disk, starts k3s server and waits for its node Ready. k3s
// runs until Stop, not until ctx ends, so it outlives the components that use
// it.
//
// k3s runs on P-384 keys. Before every start the keys k3s would otherwise
// make are seeded, and certificates near expiry or not on P-384 are
// re-issued. k3s writes its leaf certificates with P-256 keys at its first
// start, so once its node is Ready they are re-issued, the serving
// certificate is put in the k3s-serving Secret and k3s is restarted once.
func Start(ctx context.Context, c Config) (*Managed, error) {
	if c.K3sDataDir == "" {
		c.K3sDataDir = k3spki.DefaultDataDir
	}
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

	logFile, err := openLog(filepath.Join(c.DataDir, "k3s.log"))
	if err != nil {
		return nil, fmt.Errorf("k3s log: %w", err)
	}
	m := &Managed{Binary: binary, srv: &Server{
		Binary:       binary,
		Args:         ServerArgs(authzPath, c.Kubeconfig),
		Prepare:      func() error { return prepare(c.K3sDataDir) },
		Log:          logFile,
		RestartDelay: RestartDelay,
		StopGrace:    StopGrace,
	}}
	m.run()
	log.Info().Str("binary", binary).Msg("Waiting for the k3s server node")
	if err := WaitReady(ctx, c.Kubeconfig, ReadyTimeout); err != nil {
		m.Stop()
		return nil, err
	}
	log.Info().Msg("k3s server node Ready")

	n, err := k3spki.Reissue(c.K3sDataDir, ReissueBefore)
	if err == nil && n > 0 {
		log.Info().Int("count", n).Msg("Re-issued k3s certificates with P-384 keys, restarting k3s")
		err = restart(ctx, m, c)
	}
	if err != nil {
		m.Stop()
		return nil, fmt.Errorf("k3s certificates: %w", err)
	}
	return m, nil
}

// prepare seeds k3s's keys and re-issues its certificates before k3s
// starts.
func prepare(dataDir string) error {
	if err := k3spki.SeedServer(dataDir); err != nil {
		return fmt.Errorf("seeding k3s keys: %w", err)
	}
	n, err := k3spki.Reissue(dataDir, ReissueBefore)
	if err != nil {
		return fmt.Errorf("re-issuing k3s certificates: %w", err)
	}
	if n > 0 {
		log.Info().Int("count", n).Msg("Re-issued k3s certificates with P-384 keys")
	}
	return nil
}

// restart puts the re-issued serving certificate in the k3s-serving Secret,
// restarts k3s so it loads the re-issued certificates, and waits for its
// node Ready.
func restart(ctx context.Context, m *Managed, c Config) error {
	kube, err := client(c.Kubeconfig)
	if err != nil {
		return err
	}
	if err := publishServing(ctx, kube, filepath.Join(c.K3sDataDir, "server", "tls", "dynamic-cert.json")); err != nil {
		return fmt.Errorf("k3s-serving secret: %w", err)
	}
	m.halt()
	m.run()
	if err := WaitReady(ctx, c.Kubeconfig, ReadyTimeout); err != nil {
		return err
	}
	log.Info().Msg("k3s server node Ready on P-384 certificates")
	return nil
}

// publishServing writes the serving certificate and annotations in
// dynamic-cert.json, k3s's file copy of the kube-system/k3s-serving Secret,
// into the Secret. k3s prefers the file at start but syncs from the Secret
// while it runs, so both hold the P-384 certificate.
func publishServing(ctx context.Context, kube kubernetes.Interface, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var file corev1.Secret
	if err := json.Unmarshal(b, &file); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	secrets := kube.CoreV1().Secrets("kube-system")
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		s, err := secrets.Get(ctx, "k3s-serving", metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			_, err = secrets.Create(ctx, &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "k3s-serving", Namespace: "kube-system", Annotations: file.Annotations},
				Data:       file.Data,
				Type:       corev1.SecretTypeTLS,
			}, metav1.CreateOptions{})
			return err
		}
		if err != nil {
			return err
		}
		s.Annotations, s.Data = file.Annotations, file.Data
		_, err = secrets.Update(ctx, s, metav1.UpdateOptions{})
		return err
	})
}
