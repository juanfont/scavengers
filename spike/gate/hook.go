package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// ociState is the part of the OCI runtime state a hook receives on stdin.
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

// exemptNamespaces run whatever the gate says. The hook decides this alone,
// so node system pods still start while the agent is down.
var exemptNamespaces = map[string]bool{
	"kube-system":     true,
	"kube-public":     true,
	"kube-node-lease": true,
	"scav-system":     true,
}

// runHook is the createRuntime hook. Exiting non-zero makes runc fail the
// container create, so every path that is not an explicit yes from the agent
// keeps the container from starting.
func runHook(stdin io.Reader) error {
	var st ociState
	if err := json.NewDecoder(stdin).Decode(&st); err != nil {
		return fmt.Errorf("hook: decoding state: %w", err)
	}
	typ := st.Annotations[annType]
	ns := st.Annotations[annNamespace]
	switch {
	case typ == "":
		return nil // not a CRI container; tenants only come through CRI
	case typ == "sandbox":
		return nil // the pause container runs no tenant code
	case exemptNamespaces[ns]:
		return nil
	}

	socket := envOr("SCAV_GATE_SOCKET", defaultSocket)
	rep, err := call(socket, request{
		Op:        "admit",
		ID:        st.ID,
		Namespace: ns,
		Pod:       st.Annotations[annPod],
		Container: st.Annotations[annContainer],
	}, 2*time.Second)
	if err != nil {
		return fmt.Errorf("scav gate: agent unreachable, refusing %s/%s: %w", ns, st.Annotations[annPod], err)
	}
	if !rep.OK {
		return fmt.Errorf("scav gate: refusing %s/%s: %s", ns, st.Annotations[annPod], rep.Error)
	}

	// Test hook for acceptance test 4: hold an admitted start just after
	// the decision, so a reclaim can land in the window.
	if d := readDelay("/run/scav/hook-delay"); d > 0 {
		time.Sleep(d)
	}
	return nil
}

func readDelay(path string) time.Duration {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(b))
	if ms, err := strconv.Atoi(s); err == nil {
		return time.Duration(ms) * time.Millisecond
	}
	d, _ := time.ParseDuration(s)
	return d
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
