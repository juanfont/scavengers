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

	"github.com/juanfont/scavengers/internal/agent/join"
)

// stdin is where join reads the token. Tests replace it.
var stdin io.Reader = os.Stdin

// joinOptions lets tests point join and leave at a temp root and a test
// server. In the binary it changes nothing.
var joinOptions = func(*join.Options) {}

func joinCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scav join", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	server := fs.String("server", "", "the portal's https address")
	k3s := fs.String("k3s", join.DefaultK3s, "k3s binary")
	ca := fs.String("ca", "", "PEM file of CAs to trust for the server, on top of the system's")
	hook := fs.String("hook", join.DefaultHookPath, "where scav is installed, run by the base spec as the OCI hook")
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
	o := join.Options{ServerURL: *server, K3s: *k3s, HookPath: *hook, CAFile: *ca, Stderr: stderr}
	joinOptions(&o)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	st, err := join.Join(ctx, o, func() (string, error) { return readToken(stderr) })
	if err != nil {
		fmt.Fprintf(stderr, "join failed: %v\n", err)
		return 1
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
	joinOptions(&o)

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
	agentState := join.AgentStateKept(o)
	switch {
	case len(kept) > 0 && agentState:
		fmt.Fprintf(stdout, "kept %s, the agent's own state. Remove it if you won't run scav again\n", join.AgentStatePath)
		fmt.Fprintln(stdout, "left, except what is listed above")
	case len(kept) > 0:
		fmt.Fprintln(stdout, "left, except what is listed above")
	case agentState:
		fmt.Fprintf(stdout, "left. Kept %s, the agent's own state. Remove it if you won't run scav again.\n", join.AgentStatePath)
	default:
		fmt.Fprintln(stdout, "left, the machine is back to how it was")
	}
	return 0
}
