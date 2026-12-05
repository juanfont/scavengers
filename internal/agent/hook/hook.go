// Package hook is the OCI createRuntime hook decision. Exiting non-zero
// makes runc fail the container create, so every path that is not an
// explicit yes from the agent refuses.
package hook

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/juanfont/scavengers/internal/agent/api"
)

type ociState struct {
	ID          string            `json:"id"`
	Annotations map[string]string `json:"annotations"`
}

const (
	annType      = "io.kubernetes.cri.container-type"
	annNamespace = "io.kubernetes.cri.sandbox-namespace"
	annPod       = "io.kubernetes.cri.sandbox-name"
	annContainer = "io.kubernetes.cri.container-name"
)

// Decide reads the OCI state from state and returns nil to allow the start.
// Exempt namespaces are decided here alone, so node system pods still start
// while the agent is down.
func Decide(state io.Reader, exempt map[string]bool, admit func(api.Request) (api.Reply, error)) error {
	var st ociState
	if err := json.NewDecoder(state).Decode(&st); err != nil {
		return fmt.Errorf("scav gate: refusing, cannot read container state: %w", err)
	}
	typ := st.Annotations[annType]
	ns := st.Annotations[annNamespace]
	switch {
	case typ == "":
		return nil // not a CRI container; tenants only come through CRI
	case typ == "sandbox":
		return nil // the pause container runs no tenant code
	case exempt[ns]:
		return nil
	}
	pod := st.Annotations[annPod]
	rep, err := admit(api.Request{
		Op:        api.OpAdmit,
		ID:        st.ID,
		Namespace: ns,
		Pod:       pod,
		Container: st.Annotations[annContainer],
	})
	if err != nil {
		return fmt.Errorf("scav gate: agent unreachable, refusing %s/%s: %w", ns, pod, err)
	}
	if !rep.OK {
		return fmt.Errorf("scav gate: refusing %s/%s: %s", ns, pod, rep.Error)
	}
	return nil
}

// AdmitVia returns an admit function that sends one request to the hook
// socket, giving up after 2 seconds overall.
func AdmitVia(socket string) func(api.Request) (api.Reply, error) {
	return func(req api.Request) (api.Reply, error) {
		type result struct {
			rep api.Reply
			err error
		}
		ch := make(chan result, 1)
		go func() {
			c, err := api.Dial(socket)
			if err != nil {
				ch <- result{err: err}
				return
			}
			rep, err := c.Do(req)
			ch <- result{rep, err}
		}()
		t := time.NewTimer(2 * time.Second)
		defer t.Stop()
		select {
		case r := <-ch:
			return r.rep, r.err
		case <-t.C:
			return api.Reply{}, errors.New("timed out")
		}
	}
}
