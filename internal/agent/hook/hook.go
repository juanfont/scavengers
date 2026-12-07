// Package hook is the OCI createRuntime hook decision. Exiting non-zero
// makes runc fail the container create, so every path that is not an
// explicit yes from the agent refuses.
package hook

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/juanfont/scavengers/internal/agent/api"
	defaults "github.com/juanfont/scavengers/internal/agent/exempt"
)

const (
	// DefaultSocket is the hook socket the agent serves.
	DefaultSocket = "/run/scav/hook.sock"
	// EnvSocket overrides DefaultSocket for the hook.
	EnvSocket = "SCAV_HOOK_SOCKET"
)

// Run decides one container start from the OCI state on stdin and returns
// the process exit code. Any error is printed to stderr and refuses the
// start. It is the whole of scav-hook and scav hook.
func Run(stdin io.Reader, stderr io.Writer) int {
	socket := os.Getenv(EnvSocket)
	if socket == "" {
		socket = DefaultSocket
	}
	if err := Decide(stdin, defaults.Default(), AdmitVia(socket)); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

type ociState struct {
	ID          string            `json:"id"`
	Annotations map[string]string `json:"annotations"`
}

const (
	annType      = "io.kubernetes.cri.container-type"
	annNamespace = "io.kubernetes.cri.sandbox-namespace"
	annPod       = "io.kubernetes.cri.sandbox-name"
	annPodUID    = "io.kubernetes.cri.sandbox-uid"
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
		PodUID:    st.Annotations[annPodUID],
		Container: st.Annotations[annContainer],
	})
	if err != nil {
		return fmt.Errorf("scav gate: agent unreachable, refusing %s/%s: %w", ns, pod, err)
	}
	if !rep.OK {
		return fmt.Errorf("scav gate: refusing %s/%s: %s", ns, pod, rep.Error)
	}
	if d, path := testDelay(); d > 0 {
		fmt.Fprintf(os.Stderr, "scav gate: warning: test-only delay file %s in use, waiting %s after admitting %s/%s\n", path, d, ns, pod)
		time.Sleep(d)
	}
	return nil
}

// DefaultDelayFile is a test-only hook: when it exists, an admitted start
// waits the duration it holds before the hook returns. It only ever delays
// a start the agent already admitted. EnvDelayFile overrides the path.
const (
	DefaultDelayFile = "/run/scav/hook-delay"
	EnvDelayFile     = "SCAV_HOOK_DELAY_FILE"
)

// testDelay reads the delay file: milliseconds as an integer, or a Go
// duration. A missing or unreadable file means no delay. It returns the
// path it read too.
func testDelay() (time.Duration, string) {
	path := os.Getenv(EnvDelayFile)
	if path == "" {
		path = DefaultDelayFile
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, path
	}
	s := strings.TrimSpace(string(b))
	if ms, err := strconv.Atoi(s); err == nil {
		return time.Duration(ms) * time.Millisecond, path
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, path
	}
	return d, path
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
