// Package podfw keeps tenant pods off the donor's tailnet and the host. It
// owns one chain, SCAV-PODS in the mangle table, jumped to first from INPUT
// and FORWARD. NetworkPolicy is the first line, this is the second.
//
// The chain is in mangle, not filter, because kube-router puts its own jump
// first in filter INPUT and FORWARD and accepts the pod traffic policy
// allows there, so a later chain never sees it. Mangle INPUT and FORWARD run
// after nat's DNAT and routing and before filter, and kube-router leaves them
// alone.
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

// Table is the table the chain lives in.
const Table = "mangle"

// oldTable is where an earlier version put the chain. Remove clears it too.
const oldTable = "filter"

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
	// Restore applies input, a table in iptables-restore format,
	// without flushing the rest. It is one transaction: a failure changes
	// nothing.
	Restore(ctx context.Context, v6 bool, input string) error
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

// Restore implements Runner with iptables-restore or ip6tables-restore,
// --noflush so only the declared chain is replaced. It waits up to 5 s for
// the xtables lock.
func (Exec) Restore(ctx context.Context, v6 bool, input string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	bin := "iptables-restore"
	if v6 {
		bin = "ip6tables-restore"
	}
	cmd := exec.CommandContext(ctx, bin, "--noflush", "-w", "5")
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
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

// rules is the chain's content, in order. Everything that arrives from the
// bridge is filtered, whatever source address it claims.
func rules(v6 bool, gateway netip.Addr) []string {
	if v6 {
		return []string{
			"! -i " + Bridge + " -j RETURN",
			"-d " + tailnetV6 + " -j DROP",
			"-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
			// Pods and the bridge have link-local addresses even on a v4
			// cluster, so a host service on :: would answer a pod. TCP and
			// UDP only: NDP is ICMPv6 and must work.
			"-p tcp -m addrtype --dst-type LOCAL -j DROP",
			"-p udp -m addrtype --dst-type LOCAL -j DROP",
			"-p udp -d ff00::/8 -j DROP",
		}
	}
	gw := gateway.String() + "/32"
	return []string{
		// The gateway is local on every interface once cni0 holds it, so
		// the DNS forwarder would answer the LAN. Drop that before the
		// RETURN that lets everything not from pods through.
		"! -i " + Bridge + " -d " + gw + " -p udp --dport 53 -j DROP",
		"! -i " + Bridge + " -d " + gw + " -p tcp --dport 53 -j DROP",
		"! -i " + Bridge + " -j RETURN",
		// DNS to the forwarder is the one thing for the host a pod may
		// send. RETURN, not ACCEPT: in mangle ACCEPT would only skip the
		// rest of mangle, and filter still runs either way.
		"-d " + gw + " -p udp --dport 53 -j RETURN",
		"-d " + gw + " -p tcp --dport 53 -j RETURN",
		"-d " + tailnetV4 + " -j DROP",
		// Replies to the host's own connections to pods, such as probes.
		// RETURN, so later chains still see them.
		"-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
		// Anything left for the host itself. A forwarded packet is never
		// for a local address, so this only meets INPUT.
		"-m addrtype --dst-type LOCAL -j DROP",
		// Broadcast and multicast listeners on the host, such as mDNS.
		"-m addrtype --dst-type BROADCAST -j DROP",
		"-m addrtype --dst-type MULTICAST -j DROP",
	}
}

// restoreInput is the table input that declares the chain, which resets it,
// and fills it, in one transaction.
func restoreInput(v6 bool, gateway netip.Addr) string {
	var b strings.Builder
	b.WriteString("*" + Table + "\n:" + Chain + " - [0:0]\n")
	for _, r := range rules(v6, gateway) {
		b.WriteString("-A " + Chain + " " + r + "\n")
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// Install replaces the chain's content in one transaction, so pods are never
// unfiltered while it changes and a failure leaves the old chain whole, then
// makes sure INPUT and FORWARD each jump to it once. It is idempotent.
// gateway is the bridge address, the pod range's first, and must be in
// podCIDR. The rules match the bridge, not the range, so a pod cannot slip
// past them with a forged source address.
func Install(ctx context.Context, r Runner, podCIDR netip.Prefix, gateway netip.Addr) error {
	if !podCIDR.Contains(gateway) {
		return fmt.Errorf("gateway %s is not in pod range %s", gateway, podCIDR)
	}
	if err := install(ctx, r, false, gateway); err != nil {
		return fmt.Errorf("iptables: %w", err)
	}
	if err := install(ctx, r, true, gateway); err != nil {
		if v6Missing(err) {
			return nil
		}
		return fmt.Errorf("ip6tables: %w", err)
	}
	return nil
}

func install(ctx context.Context, r Runner, v6 bool, gateway netip.Addr) error {
	if err := r.Restore(ctx, v6, restoreInput(v6, gateway)); err != nil {
		return fmt.Errorf("filling chain %s: %w", Chain, err)
	}
	for _, from := range []string{"INPUT", "FORWARD"} {
		err := r.Run(ctx, v6, "-t", Table, "-C", from, "-j", Chain)
		if err == nil {
			continue
		}
		if !exitCode1(err) {
			return fmt.Errorf("checking the jump from %s: %w", from, err)
		}
		if err := r.Run(ctx, v6, "-t", Table, "-I", from, "1", "-j", Chain); err != nil {
			return fmt.Errorf("adding the jump from %s: %w", from, err)
		}
	}
	// An agent that ran an earlier version has a copy in the filter table.
	return removeFrom(ctx, r, v6, oldTable)
}

// Remove deletes the jumps and the chain, in mangle and in the filter table
// an earlier version used. What is already gone is not an error, so it is
// safe to call twice, or on a machine that never had them.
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
	for _, table := range []string{Table, oldTable} {
		if err := removeFrom(ctx, r, v6, table); err != nil {
			return err
		}
	}
	return nil
}

// removeFrom deletes the jumps and the chain in one table. What is already
// gone is not an error.
func removeFrom(ctx context.Context, r Runner, v6 bool, table string) error {
	// iptables cannot name a missing chain in a jump, and fails a delete of
	// one with status 2, so a missing chain means nothing to do.
	if err := r.Run(ctx, v6, "-t", table, "-L", Chain, "-n"); err != nil {
		if exitCode1(err) {
			return nil
		}
		return fmt.Errorf("listing %s in %s: %w", Chain, table, err)
	}
	for _, from := range []string{"INPUT", "FORWARD"} {
		// A bound, in case a delete reports success and changes nothing.
		for range 16 {
			err := r.Run(ctx, v6, "-t", table, "-D", from, "-j", Chain)
			if err == nil {
				continue
			}
			if !exitCode1(err) {
				return fmt.Errorf("deleting the jump from %s %s: %w", table, from, err)
			}
			break
		}
	}
	for _, op := range []string{"-F", "-X"} {
		if err := r.Run(ctx, v6, "-t", table, op, Chain); err != nil && !exitCode1(err) {
			return fmt.Errorf("%s %s in %s: %w", op, Chain, table, err)
		}
	}
	return nil
}

// Ensure is Install for a periodic check. It leaves the chain alone when
// every rule and both jumps are there, as a restore resets the chain's
// packet counters, and installs it otherwise.
func Ensure(ctx context.Context, r Runner, podCIDR netip.Prefix, gateway netip.Addr) error {
	if present(ctx, r, false, gateway) && present(ctx, r, true, gateway) {
		return nil
	}
	return Install(ctx, r, podCIDR, gateway)
}

// present reports whether the chain holds every rule and INPUT and FORWARD
// jump to it. Any doubt reads as missing, except no ip6tables, which counts
// as there as it does for Install.
func present(ctx context.Context, r Runner, v6 bool, gateway netip.Addr) bool {
	check := func(args ...string) bool {
		err := r.Run(ctx, v6, append([]string{"-t", Table, "-C"}, args...)...)
		return err == nil || (v6 && v6Missing(err))
	}
	for _, from := range []string{"INPUT", "FORWARD"} {
		if !check(from, "-j", Chain) {
			return false
		}
	}
	for _, rule := range rules(v6, gateway) {
		if !check(append([]string{Chain}, strings.Fields(rule)...)...) {
			return false
		}
	}
	return true
}
