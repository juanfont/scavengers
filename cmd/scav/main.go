// Command scav lends an idle GPU machine and gives it back to its owner.
//
//	scav agent [flags]          the agent, as root
//	scav hook                   the OCI createRuntime hook, state on stdin
//	scav join --server URL      join a cluster, as root
//	scav leave                  leave it and remove what join wrote, as root
//	scav status|pause|resume|reclaim --wait|exec -- CMD|release
//	                            owner commands
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/juanfont/scavengers/internal/agent/daemon"
	"github.com/juanfont/scavengers/internal/agent/exempt"
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/gpu/fake"
	"github.com/juanfont/scavengers/internal/agent/hook"
	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/proc"
	"github.com/juanfont/scavengers/internal/agent/runtime"
	"github.com/juanfont/scavengers/internal/cli"
)

const (
	defaultHookSocket = "/run/scav/hook.sock"
	envHookSocket     = "SCAV_HOOK_SOCKET"
	fakeMirrorUUID    = "GPU-fake-mirror"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "agent":
			os.Exit(runAgent(os.Args[2:]))
		case "hook":
			os.Exit(runHook())
		}
	}
	cli.OpenGPU = func() (gpu.GPU, func(), error) {
		g, _, closeFn, err := openNVML("/proc")
		return g, closeFn, err
	}
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr))
}

// runHook decides one container start. Any error refuses it.
func runHook() int {
	socket := os.Getenv(envHookSocket)
	if socket == "" {
		socket = defaultHookSocket
	}
	if err := hook.Decide(os.Stdin, exempt.Default(), hook.AdmitVia(socket)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func runAgent(args []string) int {
	fs := flag.NewFlagSet("scav agent", flag.ContinueOnError)
	statePath := fs.String("state", "/var/lib/scav/state.json", "state file")
	hookSocket := fs.String("hook-socket", defaultHookSocket, "hook socket")
	ownerSocket := fs.String("owner-socket", cli.DefaultOwnerSocket, "owner socket")
	criSocket := fs.String("cri", "/run/k3s/containerd/containerd.sock", "CRI socket")
	nriSocket := fs.String("nri", "", "NRI socket, empty turns the NRI check off")
	gpuKind := fs.String("gpu", "nvml", "GPU backend: nvml or fake-mirror")
	fakeExtra := fs.String("gpu-fake-extra", "", "with fake-mirror, a file of extra GPU processes, one \"pid usedBytes compute\" per line")
	procRoot := fs.String("proc-root", "/proc", "proc root")
	cgroupRoot := fs.String("cgroup-root", "/sys/fs/cgroup", "cgroup v2 root")
	k3s := fs.String("k3s", join.DefaultK3s, "k3s binary, run as the k3s agent once this machine has joined")
	reportInterval := fs.Duration("report-interval", 5*time.Second, "time between reports to the server, once this machine has joined")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "scav agent: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *gpuKind != "nvml" && *gpuKind != "fake-mirror" {
		fmt.Fprintf(os.Stderr, "scav agent: unknown --gpu %q, want nvml or fake-mirror\n", *gpuKind)
		return 2
	}
	if *fakeExtra != "" && *gpuKind != "fake-mirror" {
		fmt.Fprintln(os.Stderr, "scav agent: --gpu-fake-extra needs --gpu=fake-mirror")
		return 2
	}
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	ex := exempt.Default()
	cri, err := runtime.NewCRI(*criSocket, *procRoot, ex)
	if err != nil {
		log.Printf("scav agent: %v", err)
		return 1
	}
	defer cri.Close()

	cfg := daemon.Config{
		StatePath:      *statePath,
		HookSocket:     *hookSocket,
		OwnerSocket:    *ownerSocket,
		CRISocket:      *criSocket,
		NRISocket:      *nriSocket,
		ProcRoot:       *procRoot,
		CgroupRoot:     *cgroupRoot,
		Exempt:         ex,
		Runtime:        cri,
		Cached:         cri.Cached,
		K3s:            *k3s,
		ReportInterval: *reportInterval,
	}
	switch *gpuKind {
	case "nvml":
		open := func() (gpu.GPU, func() (bool, error), func(), error) { return openNVML(*procRoot) }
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
		if *fakeExtra != "" {
			log.Printf("WARNING: fake GPU extra processes from %s, for tests only", *fakeExtra)
		}
		// The fake GPU has its own CRI client, so its polling never
		// refreshes the tenant cache the agent's reclaim falls back on.
		// With NVML nothing does that either.
		fcri, err := runtime.NewCRI(*criSocket, *procRoot, ex)
		if err != nil {
			log.Printf("scav agent: %v", err)
			return 1
		}
		defer fcri.Close()
		pids := func() []int { return tenantPIDs(fcri, *procRoot) }
		if *fakeExtra != "" {
			cfg.GPU = fake.MirrorWithExtra(fakeMirrorUUID, pids, fake.ExtraFile(*fakeExtra))
		} else {
			cfg.GPU = fake.Mirror(fakeMirrorUUID, pids)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := daemon.Run(ctx, cfg); err != nil {
		log.Printf("scav agent: %v", err)
		return 1
	}
	log.Printf("scav agent: stopped")
	return 0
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
