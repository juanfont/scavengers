// Command scav lends an idle GPU machine and gives it back to its owner.
//
//	scav agent [flags]          the agent, as root
//	scav hook                   the OCI createRuntime hook, state on stdin
//	scav join --server URL      join a cluster, as root
//	scav leave                  leave it and remove what join wrote, as root
//	scav version [--bundle]     print the version, or the files this build carries
//	scav install-carried DIR    extract them into DIR, run by an agent updating to this scav
//	scav status|pause|resume|reclaim --wait|exec -- CMD|release
//	                            owner commands
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/agent/daemon"
	"github.com/juanfont/scavengers/internal/agent/exempt"
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/gpu/fake"
	"github.com/juanfont/scavengers/internal/agent/hook"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/machine"
	"github.com/juanfont/scavengers/internal/agent/proc"
	"github.com/juanfont/scavengers/internal/agent/runtime"
	"github.com/juanfont/scavengers/internal/cli"
	"github.com/juanfont/scavengers/internal/version"
)

const (
	defaultHookSocket = hook.DefaultSocket
	fakeMirrorUUID    = "GPU-fake-mirror"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "agent":
			os.Exit(runAgent(os.Args[2:]))
		case "hook":
			os.Exit(runHook())
		case "version":
			os.Exit(versionCmd(os.Args[2:], os.Stdout, os.Stderr))
		case "install-carried":
			os.Exit(installCarriedCmd(os.Args[2:], os.Stdout, os.Stderr, bundle.K3s, bundle.Hook))
		}
	}
	cli.OpenGPU = func() (gpu.GPU, func(), error) {
		g, _, closeFn, err := openNVML("/proc")
		return g, closeFn, err
	}
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}

// runHook decides one container start. Any error refuses it.
func runHook() int { return hook.Run(os.Stdin, os.Stderr) }

// agentFlags are scav agent's flags.
type agentFlags struct {
	statePath, hookSocket, ownerSocket, criSocket, nriSocket string
	gpuKind, fakeExtra, procRoot, cgroupRoot, k3s            string
	releasePub                                               string
	reportInterval, cooldown, unreconciledAfter              time.Duration
}

const (
	// serverReportFresh is how old a report the server still counts, as
	// controller.ReportFresh.
	serverReportFresh = 15 * time.Second
	// reportIntervalWarn is the longest interval that leaves the server two
	// lost reports before it stops counting the machine.
	reportIntervalWarn = 5 * time.Second
)

// errFlagParse marks a flag the flag package could not parse. It has
// printed the error and usage already.
var errFlagParse = errors.New("bad flags")

// parseAgentFlags parses and checks scav agent's flags.
func parseAgentFlags(args []string) (agentFlags, error) {
	var o agentFlags
	fs := flag.NewFlagSet("scav agent", flag.ContinueOnError)
	fs.StringVar(&o.statePath, "state", "/var/lib/scav/state.json", "state file")
	fs.StringVar(&o.hookSocket, "hook-socket", defaultHookSocket, "hook socket")
	fs.StringVar(&o.ownerSocket, "owner-socket", cli.DefaultOwnerSocket, "owner socket")
	fs.StringVar(&o.criSocket, "cri", "/run/k3s/containerd/containerd.sock", "CRI socket")
	fs.StringVar(&o.nriSocket, "nri", "", "NRI socket, empty turns the NRI check off")
	fs.StringVar(&o.gpuKind, "gpu", "nvml", "GPU backend: nvml or fake-mirror")
	fs.StringVar(&o.fakeExtra, "gpu-fake-extra", "", "with fake-mirror, a file of extra GPU processes, one \"pid usedBytes compute\" per line")
	fs.StringVar(&o.procRoot, "proc-root", "/proc", "proc root")
	fs.StringVar(&o.cgroupRoot, "cgroup-root", "/sys/fs/cgroup", "cgroup v2 root")
	fs.StringVar(&o.k3s, "k3s", "", "k3s binary, run as the k3s agent once this machine has joined. Default the one this build carries, or "+join.DefaultK3s)
	fs.DurationVar(&o.reportInterval, "report-interval", 5*time.Second, "time between reports to the server, once this machine has joined. The server treats a report older than "+serverReportFresh.String()+" as stale and stops lending the machine, so keep this at "+reportIntervalWarn.String()+" or less")
	fs.StringVar(&o.releasePub, "release-pub", "", "check updates against the ML-DSA-87 key in this file, base64, instead of the release key. For tests only")
	fs.DurationVar(&o.cooldown, "cooldown", machine.Cooldown, "quiet time after the owner leaves before lending again")
	fs.DurationVar(&o.unreconciledAfter, "unreconciled-after", 5*time.Minute, "time without an answer from the server before the agent reconciles its pods with the next answer that lists them. Nothing is killed meanwhile")
	if err := fs.Parse(args); err != nil {
		return o, fmt.Errorf("%w: %w", errFlagParse, err)
	}
	switch {
	case fs.NArg() != 0:
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case o.gpuKind != "nvml" && o.gpuKind != "fake-mirror":
		return o, fmt.Errorf("unknown --gpu %q, want nvml or fake-mirror", o.gpuKind)
	case o.fakeExtra != "" && o.gpuKind != "fake-mirror":
		return o, errors.New("--gpu-fake-extra needs --gpu=fake-mirror")
	case o.reportInterval <= 0:
		return o, errors.New("--report-interval must be positive")
	case o.cooldown <= 0:
		return o, errors.New("--cooldown must be positive")
	case o.unreconciledAfter <= 0:
		return o, errors.New("--unreconciled-after must be positive")
	}
	return o, nil
}

// warnings are what the agent logs at startup about flags it accepted.
func (o agentFlags) warnings() []string {
	var w []string
	if o.reportInterval > reportIntervalWarn {
		w = append(w, fmt.Sprintf("WARNING: --report-interval %s is above %s. The server treats a report older than %s as stale, so a lost report or two stops this machine lending", o.reportInterval, reportIntervalWarn, serverReportFresh))
	}
	return w
}

// config is the daemon config the flags give, without the runtime and GPU.
func (o agentFlags) config() daemon.Config {
	return daemon.Config{
		StatePath:         o.statePath,
		HookSocket:        o.hookSocket,
		OwnerSocket:       o.ownerSocket,
		CRISocket:         o.criSocket,
		NRISocket:         o.nriSocket,
		ProcRoot:          o.procRoot,
		CgroupRoot:        o.cgroupRoot,
		K3s:               o.k3s,
		ReportInterval:    o.reportInterval,
		Cooldown:          o.cooldown,
		UnreconciledAfter: o.unreconciledAfter,
		K3sFile:           carried(bundle.K3s),
		HookFile:          carried(bundle.Hook),
	}
}

// carried is the file fn returns, or nil when this build does not carry it.
func carried(fn func() (bundle.File, bool)) *bundle.File {
	if f, ok := fn(); ok {
		return &f
	}
	return nil
}

func runAgent(args []string) int {
	o, err := parseAgentFlags(args)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		if !errors.Is(err, errFlagParse) {
			fmt.Fprintf(os.Stderr, "scav agent: %v\n", err)
		}
		return 2
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	for _, w := range o.warnings() {
		log.Print(w)
	}

	ex := exempt.Default()
	cri, err := runtime.NewCRI(o.criSocket, o.procRoot, ex)
	if err != nil {
		log.Printf("scav agent: %v", err)
		return 1
	}
	defer cri.Close()

	cfg := o.config()
	cfg.ReleasePub = o.logRelease()
	cfg.Exempt = ex
	cfg.Runtime = cri
	cfg.Cached = cri.Cached
	switch o.gpuKind {
	case "nvml":
		open := func() (gpu.GPU, func() (bool, error), func(), error) { return openNVML(o.procRoot) }
		g, check, closeFn, err := open()
		if err != nil {
			// The agent still runs, so the machine is held as
			// gpu-unreadable instead of lent blind, until a retry opens
			// NVML.
			log.Printf("nvml: %v, retrying every %s", err, retryEvery)
			r := newRetryGPU(open, err, time.Now)
			defer r.Close()
			cfg.GPU = r
			cfg.DriverCheck = r.DriverCheck
			break
		}
		defer closeFn()
		cfg.GPU = g
		cfg.DriverCheck = check
	case "fake-mirror":
		log.Printf("WARNING: fake GPU in use: this agent does not see real GPUs. --gpu=fake-mirror is for tests only")
		if o.fakeExtra != "" {
			log.Printf("WARNING: fake GPU extra processes from %s, for tests only", o.fakeExtra)
		}
		// The fake GPU has its own CRI client, so its polling never
		// refreshes the tenant cache the agent's reclaim falls back on.
		// With NVML nothing does that either.
		fcri, err := runtime.NewCRI(o.criSocket, o.procRoot, ex)
		if err != nil {
			log.Printf("scav agent: %v", err)
			return 1
		}
		defer fcri.Close()
		pids := func() []int { return tenantPIDs(fcri, o.procRoot) }
		if o.fakeExtra != "" {
			cfg.GPU = fake.MirrorWithExtra(fakeMirrorUUID, pids, fake.ExtraFile(o.fakeExtra))
		} else {
			cfg.GPU = fake.Mirror(fakeMirrorUUID, pids)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	err = daemon.Run(ctx, cfg)
	switch code := exitCode(err); code {
	case 0:
		log.Printf("scav agent: stopped")
		return 0
	case exitUpdated:
		log.Printf("scav agent: updated, exiting %d to be started again", exitUpdated)
		return code
	default:
		log.Printf("scav agent: %v", err)
		return code
	}
}

// tenantPIDs is the fake mirror's view of the card: every process in
// procRoot whose container is a current tenant. With the runtime down it
// uses the last tenant list.
func tenantPIDs(cri *runtime.CRI, procRoot string) []int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tenants, err := cri.Tenants(ctx)
	if err != nil {
		tenants = cri.Cached()
	}
	ids := make(map[string]bool, len(tenants))
	for _, t := range tenants {
		ids[t.ID] = true
	}
	if len(ids) == 0 {
		return nil
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		if id, ok, err := proc.ContainerOf(procRoot, pid); err == nil && ok && ids[id] {
			pids = append(pids, pid)
		}
	}
	return pids
}

// versionCmd prints the version, or with --bundle one line per file this
// build carries. A release build that lacks one, or carries one that does
// not match its pin, exits 1.
func versionCmd(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 0:
		fmt.Fprintln(stdout, version.String())
		return 0
	case len(args) == 1 && args[0] == "--bundle":
		return bundleReport(stdout, stderr, bundle.Release, bundle.K3s, bundle.Hook)
	}
	fmt.Fprintln(stderr, "usage: scav version [--bundle]")
	return 2
}

func bundleReport(stdout, stderr io.Writer, release bool, k3s, hook func() (bundle.File, bool)) int {
	return bundle.Report(stdout, stderr, release, bundle.Entry{Name: "k3s", Get: k3s}, bundle.Entry{Name: join.HookName, Get: hook})
}
