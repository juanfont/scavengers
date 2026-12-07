package main

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/juanfont/scavengers/deploy"
	"github.com/juanfont/scavengers/deploy/bundle"
	"github.com/juanfont/scavengers/internal/agent/daemon"
	"github.com/juanfont/scavengers/internal/extract"
	"github.com/juanfont/scavengers/internal/update"
)

// exitUpdated tells the unit the agent updated itself and wants to start
// again. join's unit restarts on it.
const exitUpdated = 75

// exitCode is scav agent's exit status for Run's error.
func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, daemon.ErrUpdated):
		return exitUpdated
	}
	return 1
}

// releaseKey is the key releases are checked with: the one every build
// carries, or --release-pub's, which warns.
func (o agentFlags) releaseKey() (*mldsa.PublicKey, string, error) {
	if o.releasePub == "" {
		pub, err := update.ParsePublicKey(deploy.ReleasePub)
		return pub, "", err
	}
	b, err := os.ReadFile(o.releasePub)
	if err != nil {
		return nil, "", err
	}
	pub, err := update.ParsePublicKey(b)
	if err != nil {
		return nil, "", fmt.Errorf("--release-pub %s: %w", o.releasePub, err)
	}
	return pub, fmt.Sprintf("WARNING: updates are checked against the key in %s, not the release key. --release-pub is for tests only", o.releasePub), nil
}

// installCarriedCmd is scav install-carried <dir>: it extracts the k3s and
// scav-hook this build carries into dir and prints one "name path" line for
// each. An agent runs it on the scav it updates to, before it starts again.
func installCarriedCmd(args []string, stdout, stderr io.Writer, k3s, hook func() (bundle.File, bool)) int {
	if len(args) != 1 || args[0] == "" {
		fmt.Fprintln(stderr, "usage: scav install-carried <dir>")
		return 2
	}
	for _, get := range []func() (bundle.File, bool){k3s, hook} {
		f, ok := get()
		if !ok {
			continue
		}
		p, err := extract.Install(args[0], f)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", f.Name, err)
			return 1
		}
		fmt.Fprintf(stdout, "%s %s\n", f.Name, p)
	}
	return 0
}

// logRelease logs the key warning, if any, and returns the key for the
// daemon. Without a key the agent still runs and refuses every update.
func (o agentFlags) logRelease() *mldsa.PublicKey {
	pub, warn, err := o.releaseKey()
	if err != nil {
		log.Printf("release key: %v, refusing every update", err)
		return nil
	}
	if warn != "" {
		log.Print(warn)
	}
	return pub
}
