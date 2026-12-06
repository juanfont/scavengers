// Package podfw keeps tenant pods off the donor's tailnet and the host. It
// owns one chain, SCAV-PODS in the filter table, jumped to first from INPUT
// and FORWARD. NetworkPolicy is the first line, this is the second.
//
// The chain only acts on pod traffic. Its first rule returns anything that
// does not come from the pod range (v4) or the cni0 bridge (v6), so the
// jumps hold no address and Remove can delete them without knowing it.
package podfw

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Chain is the chain the agent owns.
const Chain = "SCAV-PODS"

// Bridge is the CNI bridge the v6 rules match on.
const Bridge = "cni0"

const (
	tailnetV4 = "100.64.0.0/10"
	tailnetV6 = "fd7a:115c:a1e0::/48"
)

// Runner runs iptables, or ip6tables when v6 is set. An error with
// ExitCode() 1 from a check means the rule is not there.
type Runner interface {
	Run(ctx context.Context, v6 bool, args ...string) error
}

// Exec runs iptables and ip6tables on PATH.
type Exec struct{}

// Run implements Runner. It waits up to 5 s for the xtables lock.
func (Exec) Run(ctx context.Context, v6 bool, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	bin := "iptables"
	if v6 {
		bin = "ip6tables"
	}
	out, err := exec.CommandContext(ctx, bin, append([]string{"-w", "5"}, args...)...).CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return &exitError{bin: bin, code: ee.ExitCode(), msg: strings.TrimSpace(string(out))}
		}
		return err
	}
	return nil
}

type exitError struct {
	bin  string
	code int
	msg  string
}

func (e *exitError) Error() string {
	if e.msg == "" {
		return fmt.Sprintf("%s exited %d", e.bin, e.code)
	}
	return fmt.Sprintf("%s exited %d: %s", e.bin, e.code, e.msg)
}

func (e *exitError) ExitCode() int { return e.code }

func exitCode1(err error) bool {
	var ec interface{ ExitCode() int }
	return errors.As(err, &ec) && ec.ExitCode() == 1
}

var noV6Once sync.Once

// v6Missing handles a missing ip6tables binary: hosts without IPv6 tooling
// exist, so the v6 part counts as done. It says so once.
func v6Missing(err error) bool {
	if !errors.Is(err, exec.ErrNotFound) {
		return false
	}
	noV6Once.Do(func() { log.Printf("podfw: ip6tables not found, skipping the IPv6 rules") })
	return true
}

func rule(chain string, args ...string) []string {
	return append([]string{"-t", "filter", "-A", chain}, args...)
}

// rules is the chain's content, in order.
func rules(v6 bool, podCIDR netip.Prefix, gateway netip.Addr) [][]string {
	if v6 {
		return [][]string{
			rule(Chain, "!", "-i", Bridge, "-j", "RETURN"),
			rule(Chain, "-d", tailnetV6, "-j", "DROP"),
		}
	}
	gw := gateway.String() + "/32"
	return [][]string{
		rule(Chain, "!", "-s", podCIDR.String(), "-j", "RETURN"),
		rule(Chain, "-d", gw, "-p", "udp", "--dport", "53", "-j", "ACCEPT"),
		rule(Chain, "-d", gw, "-p", "tcp", "--dport", "53", "-j", "ACCEPT"),
		rule(Chain, "-d", tailnetV4, "-j", "DROP"),
		// Replies to the host's own connections to pods, such as probes.
		rule(Chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"),
		// Anything left for the host itself. A forwarded packet is never
		// for a local address, so this only meets INPUT.
		rule(Chain, "-m", "addrtype", "--dst-type", "LOCAL", "-j", "DROP"),
	}
}

// Install flushes and refills the chain and makes sure INPUT and FORWARD
// each jump to it once. It is idempotent. podCIDR is the pod range and
// gateway the bridge address, the range's first.
func Install(ctx context.Context, r Runner, podCIDR netip.Prefix, gateway netip.Addr) error {
	if err := install(ctx, r, false, podCIDR, gateway); err != nil {
		return fmt.Errorf("iptables: %w", err)
	}
	if err := install(ctx, r, true, podCIDR, gateway); err != nil {
		if v6Missing(err) {
			return nil
		}
		return fmt.Errorf("ip6tables: %w", err)
	}
	return nil
}

func install(ctx context.Context, r Runner, v6 bool, podCIDR netip.Prefix, gateway netip.Addr) error {
	if err := r.Run(ctx, v6, "-t", "filter", "-N", Chain); err != nil && !exitCode1(err) {
		return fmt.Errorf("creating chain %s: %w", Chain, err)
	}
	if err := r.Run(ctx, v6, "-t", "filter", "-F", Chain); err != nil {
		return fmt.Errorf("flushing chain %s: %w", Chain, err)
	}
	for _, a := range rules(v6, podCIDR, gateway) {
		if err := r.Run(ctx, v6, a...); err != nil {
			return fmt.Errorf("adding a rule to %s: %w", Chain, err)
		}
	}
	for _, from := range []string{"INPUT", "FORWARD"} {
		err := r.Run(ctx, v6, "-t", "filter", "-C", from, "-j", Chain)
		if err == nil {
			continue
		}
		if !exitCode1(err) {
			return fmt.Errorf("checking the jump from %s: %w", from, err)
		}
		if err := r.Run(ctx, v6, "-t", "filter", "-I", from, "1", "-j", Chain); err != nil {
			return fmt.Errorf("adding the jump from %s: %w", from, err)
		}
	}
	return nil
}

// Remove deletes the jumps and the chain. What is already gone is not an
// error, so it is safe to call twice, or on a machine that never had them.
func Remove(ctx context.Context, r Runner) error {
	if err := remove(ctx, r, false); err != nil {
		return fmt.Errorf("iptables: %w", err)
	}
	if err := remove(ctx, r, true); err != nil && !v6Missing(err) {
		return fmt.Errorf("ip6tables: %w", err)
	}
	return nil
}

func remove(ctx context.Context, r Runner, v6 bool) error {
	for _, from := range []string{"INPUT", "FORWARD"} {
		// A bound, in case a delete reports success and changes nothing.
		for range 16 {
			err := r.Run(ctx, v6, "-t", "filter", "-D", from, "-j", Chain)
			if err == nil {
				continue
			}
			if !exitCode1(err) {
				return fmt.Errorf("deleting the jump from %s: %w", from, err)
			}
			break
		}
	}
	for _, op := range []string{"-F", "-X"} {
		if err := r.Run(ctx, v6, "-t", "filter", op, Chain); err != nil && !exitCode1(err) {
			return fmt.Errorf("%s %s: %w", op, Chain, err)
		}
	}
	return nil
}
