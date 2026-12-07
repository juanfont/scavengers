package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/agent/gpu"
	"github.com/juanfont/scavengers/internal/agent/join"
)

// OpenGPU opens the GPU backend leave checks the card with. The binary sets
// it to NVML. Nil, or an error, means leave checks only the pods' cgroups,
// and says so.
var OpenGPU func() (gpu.GPU, func(), error)

// stdin is where join reads the token. Tests replace it.
var stdin io.Reader = os.Stdin

// joinOptions lets tests point join and leave at a temp root and a test
// server. In the binary it changes nothing.
var joinOptions = func(*join.Options) {}

func joinCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scav join", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	server := fs.String("server", "", "the portal's https address")
	k3s := fs.String("k3s", "", "k3s binary. Default the one this build carries, or "+join.DefaultK3s)
	ca := fs.String("ca", "", "PEM file of CAs to trust for the portal, on top of the system's. The agent's tailnet node checks Headscale against the system's roots only")
	hook := fs.String("hook", "", "scav-hook, or scav, that the base spec runs as the OCI hook on every container start. Default the scav-hook this build carries")
	forceClean := fs.Bool("force-clean", false, "remove k3s's node identity files, and Scav's own cni0 bridge if it is there, before joining")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *server == "" {
		return badUsage(stderr)
	}
	if *ca != "" {
		// join.json records it for leave, which may run from anywhere.
		abs, err := filepath.Abs(*ca)
		if err != nil {
			fmt.Fprintf(stderr, "join failed: %v\n", err)
			return 1
		}
		*ca = abs
	}
	o := join.Options{ServerURL: *server, K3s: *k3s, HookPath: *hook, CAFile: *ca, Stderr: stderr, ForceClean: *forceClean}
	if f, ok := bundle.K3s(); ok {
		o.K3sFile = &f
	}
	if f, ok := bundle.Hook(); ok {
		o.HookFile = &f
	}
	joinOptions(&o)
	var found join.K3sLeftovers
	if o.ForceClean {
		found = join.FindK3sLeftovers(o)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	st, err := join.Join(ctx, o, func() (string, error) { return readToken(stderr) })
	if err != nil {
		fmt.Fprintf(stderr, "join failed: %v\n", err)
		return 1
	}
	if msg := removedK3s(found); msg != "" {
		fmt.Fprintln(stdout, msg)
	}
	fmt.Fprintf(stdout, "joined as %s, waiting for approval\n", st.NodeName)
	return 0
}

// readToken prompts on a terminal, or reads the first line of stdin. The token
// is never echoed back.
func readToken(stderr io.Writer) (string, error) {
	if f, ok := stdin.(*os.File); ok {
		if info, err := f.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			fmt.Fprint(stderr, "join token: ")
		}
	}
	line, err := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func leaveCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return badUsage(stderr)
	}
	o := join.Options{Stderr: stderr}
	if p := os.Getenv(EnvOwnerSocket); p != "" {
		o.OwnerSocket = p
	}
	if OpenGPU == nil {
		o.NoGPU = "no GPU backend"
	} else if g, closeGPU, err := OpenGPU(); err != nil {
		o.NoGPU = err.Error()
	} else {
		defer closeGPU()
		o.GPU = g
	}
	joinOptions(&o)
	found := join.FindK3sLeftovers(o)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	kept, err := join.Leave(ctx, o)
	for _, p := range kept {
		fmt.Fprintf(stdout, "kept %s, it changed after join\n", p)
	}
	if err != nil {
		fmt.Fprintf(stderr, "leave failed: %v\n", err)
		return 1
	}
	if join.AgentStateKept(o) {
		fmt.Fprintf(stdout, "kept %s, the agent's own state. Remove it if you won't run scav again\n", join.AgentStatePath)
	}
	if msg := removedK3s(found); msg != "" {
		fmt.Fprintln(stdout, msg)
	}
	fmt.Fprintln(stdout, "kept the rest of /var/lib/rancher/k3s and k3s's iptables chains. Remove them by hand if you won't run k3s again")
	if len(kept) > 0 {
		fmt.Fprintln(stdout, "left, removed what join wrote except what is listed above")
	} else {
		fmt.Fprintln(stdout, "left, removed what join wrote")
	}
	return 0
}

// removedK3s says which of k3s's node identity and the bridge were removed.
// join and leave fail when they cannot remove them, so what was found before
// is what went.
func removedK3s(l join.K3sLeftovers) string {
	switch {
	case len(l.Files) > 0 && l.Bridge:
		return "removed k3s's node identity and the " + join.Bridge + " bridge"
	case len(l.Files) > 0:
		return "removed k3s's node identity"
	case l.Bridge:
		return "removed the " + join.Bridge + " bridge"
	}
	return ""
}
