package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/juanfont/scavengers/internal/agent/runtime"
	"github.com/juanfont/scavengers/internal/agent/state"
)

// runtimeInfo is c.RuntimeInfo, or else rt's Info when it has one, or nil.
func runtimeInfo(c Config, rt runtime.Runtime) func(context.Context) (map[string]string, error) {
	if c.RuntimeInfo != nil {
		return c.RuntimeInfo
	}
	if i, ok := rt.(interface {
		Info(context.Context) (map[string]string, error)
	}); ok {
		return i.Info
	}
	return nil
}

// runtimeRetry is how often a held runtime check looks again.
const runtimeRetry = time.Second

var errRuntimeUnreadable = errors.New("containerd config unreadable")

// gatedRuntimes checks containerd's CRI Status verbose info: runc must run
// baseSpec, and so must nvidia when it exists. Tenant pods run under the scav
// RuntimeClass, whose handler the server limits to those two, so other
// handlers don't matter. Anything it can't read is an error.
func gatedRuntimes(info map[string]string, baseSpec string) error {
	var cfg struct {
		Containerd struct {
			Runtimes map[string]struct {
				BaseRuntimeSpec string `json:"baseRuntimeSpec"`
			} `json:"runtimes"`
		} `json:"containerd"`
	}
	raw, ok := info["config"]
	if !ok || json.Unmarshal([]byte(raw), &cfg) != nil || cfg.Containerd.Runtimes == nil {
		return errRuntimeUnreadable
	}
	rs := cfg.Containerd.Runtimes
	if r, ok := rs["runc"]; !ok || r.BaseRuntimeSpec != baseSpec {
		return errors.New("runtime runc runs without the Scav hook")
	}
	if r, ok := rs["nvidia"]; ok && r.BaseRuntimeSpec != baseSpec {
		return errors.New("runtime nvidia runs without the Scav hook")
	}
	return nil
}

// startRuntimeCheck checks the runtimes once before the gate can open, then
// every DNATInterval, or every runtimeRetry while held. A failure sets the runtime hold, a pass clears it and
// no other. Until containerd first answers, as at boot before k3s is up,
// the machine is held for runtime.
func (d *daemon) startRuntimeCheck(info func(context.Context) (map[string]string, error)) func() {
	d.checkRuntime(info)
	return func() {
		for {
			// While held, as at boot until k3s is up, look again every
			// second so the hold doesn't outlast containerd's start.
			every := d.cfg.DNATInterval
			if d.held(state.Runtime) {
				every = runtimeRetry
			}
			select {
			case <-d.ctx.Done():
				return
			case <-time.After(every):
			}
			d.checkRuntime(info)
		}
	}
}

func (d *daemon) checkRuntime(read func(context.Context) (map[string]string, error)) {
	info, err := read(d.ctx)
	if err == nil {
		err = gatedRuntimes(info, d.cfg.BaseSpec)
	} else {
		err = fmt.Errorf("%w: %v", errRuntimeUnreadable, err)
	}
	if d.ctx.Err() != nil {
		return
	}
	if err != nil {
		if !d.held(state.Runtime) {
			log.Printf("runtime: %v, holding the machine, checking again every %s", err, runtimeRetry)
			if herr := d.m.SetHold(state.Runtime, err.Error()); herr != nil {
				log.Printf("runtime: hold: %v", herr)
			}
		}
		return
	}
	if d.held(state.Runtime) {
		if err := d.m.ClearHold(state.Runtime); err != nil {
			log.Printf("runtime: clear hold: %v", err)
			return
		}
		log.Printf("runtime: runc and nvidia run the Scav hook, hold cleared")
	}
}
