package daemon

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"time"

	"github.com/rs/zerolog"

	"github.com/juanfont/scavengers/internal/agent/join"
	"github.com/juanfont/scavengers/internal/agent/podns"
	"github.com/juanfont/scavengers/internal/agent/state"
)

// startPodNS writes the resolv.conf kubelet hands to pods and binds the DNS
// forwarder on the bridge gateway, once and before k3s starts. If that fails
// the podns hold is saved first, so the gate stays shut, and the returned
// function retries every DNATInterval until it works, then clears the hold.
// It clears no other hold. The returned function also serves, and if the
// forwarder stops it holds again and rebinds. The caller runs it beside the
// other loops.
func (d *daemon) startPodNS(st join.State) func() {
	f, ups, err := d.bindPodNS(st)
	if err == nil {
		if err := d.clearPodNS(); err != nil {
			log.Printf("podns: %v", err)
		}
	} else {
		log.Printf("podns: %v, holding the machine, retrying every %s", err, d.cfg.DNATInterval)
		if herr := d.m.SetHold(state.PodNS, err.Error()); herr != nil {
			log.Printf("podns: hold: %v", herr)
		}
	}
	zl := zerolog.New(os.Stderr).With().Timestamp().Str("component", "podns").Logger()
	return func() {
		t := time.NewTicker(d.cfg.DNATInterval)
		defer t.Stop()
		for {
			if f == nil {
				select {
				case <-d.ctx.Done():
					return
				case <-t.C:
				}
				var err error
				if f, ups, err = d.bindPodNS(st); err != nil {
					log.Printf("podns: %v", err)
					f = nil
					continue
				}
				if err := d.clearPodNS(); err != nil {
					log.Printf("podns: %v", err)
				}
			}
			err := f.Serve(d.ctx, ups, zl)
			f = nil
			if d.ctx.Err() != nil {
				return
			}
			log.Printf("podns: %v, holding the machine", err)
			if herr := d.m.SetHold(state.PodNS, fmt.Sprint(err)); herr != nil {
				log.Printf("podns: hold: %v", herr)
			}
		}
	}
}

// clearPodNS drops the podns hold, left by a failed start or an earlier run,
// and no other.
func (d *daemon) clearPodNS() error {
	if !d.held(state.PodNS) {
		return nil
	}
	if err := d.m.ClearHold(state.PodNS); err != nil {
		return fmt.Errorf("clear hold: %w", err)
	}
	log.Printf("podns: serving, hold cleared")
	return nil
}

// bindPodNS writes the resolv.conf, reads the host's resolvers and binds the
// gateway.
func (d *daemon) bindPodNS(st join.State) (*podns.Forwarder, []netip.AddrPort, error) {
	_, gw, err := podRange(st)
	if err != nil {
		return nil, nil, err
	}
	if err := podns.WriteResolvConf(d.cfg.ResolvConf, gw); err != nil {
		return nil, nil, fmt.Errorf("writing %s: %w", d.cfg.ResolvConf, err)
	}
	ups, err := d.upstreams(gw)
	if err != nil {
		return nil, nil, err
	}
	f, err := podns.Listen(netip.AddrPortFrom(gw, uint16(d.cfg.PodNSPort)))
	if err != nil {
		return nil, nil, fmt.Errorf("binding the DNS forwarder: %w", err)
	}
	f.Refresh = func() ([]netip.AddrPort, error) { return d.upstreams(gw) }
	if podnsBound != nil {
		podnsBound(f)
	}
	return f, ups, nil
}

// podnsBound is a test hook, called with each forwarder once it is bound.
var podnsBound func(*podns.Forwarder)

// upstreams reads the host's resolvers, less the gateway, which would loop. A
// host with none but the gateway stays held.
func (d *daemon) upstreams(gw netip.Addr) ([]netip.AddrPort, error) {
	ups, err := podns.Upstreams(d.cfg.UpstreamFiles...)
	if err != nil {
		return nil, err
	}
	if ups = podns.WithoutAddr(ups, gw); len(ups) == 0 {
		return nil, fmt.Errorf("the host's only resolver is the bridge gateway %s", gw)
	}
	return ups, nil
}
