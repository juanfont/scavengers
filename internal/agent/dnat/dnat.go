// Package dnat keeps the one iptables rule the agent needs: locally made
// connections to the API server's virtual address, 198.18.0.1:6443, go to
// the tailnet forwarder on 127.0.0.1:16443. It is a nat OUTPUT rule, so it
// only touches the machine's own traffic, never routing.
package dnat

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// ForwardAddr is where the forwarder listens.
const ForwardAddr = "127.0.0.1:16443"

// rule is the rule after the table, the action and the chain.
var rule = []string{"-d", "198.18.0.1/32", "-p", "tcp", "--dport", "6443", "-j", "DNAT", "--to-destination", ForwardAddr}

// Iptables runs iptables with args. An error with ExitCode() 1 from a check
// means the rule is not there.
type Iptables interface {
	Run(ctx context.Context, args ...string) error
}

// Exec runs the iptables binary on PATH.
type Exec struct{}

// Run implements Iptables. It waits up to 5 s for the xtables lock.
func (Exec) Run(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "iptables", append([]string{"-w", "5"}, args...)...).CombinedOutput()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return &exitError{code: ee.ExitCode(), msg: strings.TrimSpace(string(out))}
		}
		return err
	}
	return nil
}

type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string {
	if e.msg == "" {
		return fmt.Sprintf("iptables exited %d", e.code)
	}
	return fmt.Sprintf("iptables exited %d: %s", e.code, e.msg)
}

func (e *exitError) ExitCode() int { return e.code }

func args(op string) []string {
	return append([]string{"-t", "nat", op, "OUTPUT"}, rule...)
}

// Present reports whether the rule is in place.
func Present(ctx context.Context, ipt Iptables) (bool, error) {
	err := ipt.Run(ctx, args("-C")...)
	if err == nil {
		return true, nil
	}
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) && ec.ExitCode() == 1 {
		return false, nil
	}
	return false, fmt.Errorf("checking the DNAT rule: %w", err)
}

// Ensure puts the rule in place if it is missing. inserted says it did.
func Ensure(ctx context.Context, ipt Iptables) (inserted bool, err error) {
	ok, err := Present(ctx, ipt)
	if err != nil || ok {
		return false, err
	}
	if err := ipt.Run(ctx, args("-I")...); err != nil {
		return false, fmt.Errorf("inserting the DNAT rule: %w", err)
	}
	return true, nil
}

// Remove deletes the rule, every copy of it, if it is there. removed says
// it deleted at least one.
func Remove(ctx context.Context, ipt Iptables) (removed bool, err error) {
	// A bound, in case a delete reports success and changes nothing.
	for range 16 {
		ok, err := Present(ctx, ipt)
		if err != nil || !ok {
			return removed, err
		}
		if err := ipt.Run(ctx, args("-D")...); err != nil {
			return removed, fmt.Errorf("deleting the DNAT rule: %w", err)
		}
		removed = true
	}
	return removed, errors.New("the DNAT rule is still there after 16 deletes")
}
