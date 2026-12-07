package daemon

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"time"

	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/podfw"
	"github.com/juanfont/scavengers/internal/agent/state"
)

// podRange is the incarnation's pod range and the bridge address, its first.
func podRange(st join.State) (netip.Prefix, netip.Addr, error) {
	p, err := netip.ParsePrefix(st.PodCIDR)
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, netip.Addr{}, fmt.Errorf("pod range %q is not an IPv4 prefix", st.PodCIDR)
	}
	p = p.Masked()
	return p, p.Addr().Next(), nil
}

// startPodFW installs the pod firewall before the gate can open. If that
// fails the podfw hold is saved first, so the gate stays shut. The returned
// function checks it every DNATInterval and installs it again if a firewall
// reload or a flush removed it. A failed install sets the hold, a
// working one clears it, and no other hold is touched. The caller runs the
// function beside the other loops.
func (d *daemon) startPodFW(st join.State) func() {
	d.checkPodFW(d.installPodFW(st, podfw.Install))
	return func() {
		t := time.NewTicker(d.cfg.DNATInterval)
		defer t.Stop()
		for {
			select {
			case <-d.ctx.Done():
				return
			case <-t.C:
			}
			d.checkPodFW(d.installPodFW(st, podfw.Ensure))
		}
	}
}

// checkPodFW holds the machine after a failed install and releases the
// podfw hold after a working one.
func (d *daemon) checkPodFW(err error) {
	if err != nil {
		if d.ctx.Err() != nil {
			return
		}
		if !d.held(state.PodFW) {
			log.Printf("podfw: %v, holding the machine, retrying every %s", err, d.cfg.DNATInterval)
			if herr := d.m.SetHold(state.PodFW, err.Error()); herr != nil {
				log.Printf("podfw: hold: %v", herr)
			}
		}
		return
	}
	if err := d.clearPodFW(); err != nil {
		log.Printf("podfw: %v", err)
	}
}

// clearPodFW drops the podfw hold, left by a failed install or an earlier
// run, and no other.
func (d *daemon) clearPodFW() error {
	if !d.held(state.PodFW) {
		return nil
	}
	if err := d.m.ClearHold(state.PodFW); err != nil {
		return fmt.Errorf("clear hold: %w", err)
	}
	log.Printf("podfw: installed, hold cleared")
	return nil
}

func (d *daemon) installPodFW(st join.State, install func(context.Context, podfw.Runner, netip.Prefix, netip.Addr) error) error {
	p, gw, err := podRange(st)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	if err := install(ctx, d.cfg.PodFW, p, gw); err != nil {
		return fmt.Errorf("installing the pod firewall: %w", err)
	}
	return nil
}
