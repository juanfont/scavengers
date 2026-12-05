// Command gatespike is a throwaway prototype of the Scavengers execution
// barrier: an OCI createRuntime hook that asks a local agent whether a tenant
// container may start, and the agent's gate, settle, kill and verify path.
//
//	gatespike hook                  OCI hook, reads container state on stdin
//	gatespike agent [flags]         the agent
//	gatespike reclaim               shut the gate and free the machine
//	gatespike release               open the gate
//	gatespike status                print gate state and in-flight starts
package main

import (
	"fmt"
	"os"
)

const defaultSocket = "/run/scav/gate.sock"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "hook":
		err = runHook(os.Stdin)
	case "agent":
		err = runAgent(os.Args[2:])
	case "reclaim", "release", "status":
		err = runCLI(os.Args[1], os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gatespike:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: gatespike hook|agent|reclaim|release|status")
	os.Exit(2)
}
