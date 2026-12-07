package podfw

import (
	"context"
	"slices"
	"strings"
	"sync"
)

// Fake is a Runner for tests. It records every call, as "v4 " or "v6 "
// followed by the arguments, and keeps a model of the chain and the jumps
// in each table so checks, inserts and deletes answer as iptables does.
type Fake struct {
	mu  sync.Mutex
	err error
	// restoreErr fails Restore only. A failed restore changes nothing.
	restoreErr error
	calls      []string
	restores   []string
	// chains are keyed by family and table, jumps by family, table and the
	// chain they are in.
	chains map[string][]string
	jumps  map[string]int
}

// NewFake returns a Fake with nothing in place.
func NewFake() *Fake {
	return &Fake{chains: map[string][]string{}, jumps: map[string]int{}}
}

// SetErr makes every later call fail with err, or work again if it is nil.
func (f *Fake) SetErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// SetRestoreErr makes every later Restore fail with err, or work again if it
// is nil. The chain stays as it was, as with iptables-restore.
func (f *Fake) SetRestoreErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restoreErr = err
}

// Restores returns the input of every Restore that was tried, in order.
func (f *Fake) Restores() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.restores...)
}

// Restore implements Runner. It reads the table input the package writes:
// the table line names the table, a chain line resets the chain and each -A
// line adds a rule to it.
func (f *Fake) Restore(_ context.Context, v6 bool, in string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := fam(v6)
	f.calls = append(f.calls, k+" restore")
	f.restores = append(f.restores, in)
	if f.err != nil {
		return f.err
	}
	if f.restoreErr != nil {
		return f.restoreErr
	}
	var rules []string
	table := ""
	for _, l := range strings.Split(in, "\n") {
		if t, ok := strings.CutPrefix(l, "*"); ok {
			table = t
		}
		if r, ok := strings.CutPrefix(l, "-A "+Chain+" "); ok {
			rules = append(rules, r)
		}
	}
	f.chains[k+" "+table] = rules
	return nil
}

// Calls returns every call made.
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// Jumps returns how many jumps to the chain INPUT or FORWARD has in the
// table the package uses, per family.
func (f *Fake) Jumps(v6 bool, from string) int { return f.JumpsIn(v6, Table, from) }

// JumpsIn is Jumps in a given table.
func (f *Fake) JumpsIn(v6 bool, table, from string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.jumps[fam(v6)+" "+table+" "+from]
}

// Rules returns the chain's rules in the table the package uses, as the
// arguments after -A and the chain.
func (f *Fake) Rules(v6 bool) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.chains[fam(v6)+" "+Table]...)
}

// HasChain reports whether the chain exists in the table the package uses.
func (f *Fake) HasChain(v6 bool) bool { return f.HasChainIn(v6, Table) }

// HasChainIn is HasChain in a given table.
func (f *Fake) HasChainIn(v6 bool, table string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.chains[fam(v6)+" "+table]
	return ok
}

func fam(v6 bool) string {
	if v6 {
		return "v6"
	}
	return "v4"
}

// Run implements Runner.
func (f *Fake) Run(_ context.Context, v6 bool, a ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fam(v6)+" "+strings.Join(a, " "))
	if f.err != nil {
		return f.err
	}
	no := &exitError{bin: "iptables", code: 1, msg: "no such rule or chain"}
	// Every call is -t <table> <op> <chain> ...
	k := fam(v6) + " " + a[1]
	op, chain, rest := a[2], a[3], a[4:]
	if chain == Chain {
		switch op {
		case "-C":
			if !slices.Contains(f.chains[k], strings.Join(rest, " ")) {
				return no
			}
		case "-L":
			if _, ok := f.chains[k]; !ok {
				return no
			}
		case "-N":
			if _, ok := f.chains[k]; ok {
				return no
			}
			f.chains[k] = nil
		case "-F":
			if _, ok := f.chains[k]; !ok {
				return no
			}
			f.chains[k] = nil
		case "-X":
			if _, ok := f.chains[k]; !ok {
				return no
			}
			delete(f.chains, k)
		case "-A":
			if _, ok := f.chains[k]; !ok {
				return no
			}
			f.chains[k] = append(f.chains[k], strings.Join(rest, " "))
		}
		return nil
	}
	jk := k + " " + chain
	if _, ok := f.chains[k]; !ok && (op == "-C" || op == "-D" || op == "-I") {
		// iptables cannot name a missing chain as a jump target, and says
		// so with exit status 2.
		return &exitError{bin: "iptables", code: 2, msg: "Chain '" + Chain + "' does not exist"}
	}
	switch op {
	case "-C":
		if f.jumps[jk] == 0 {
			return no
		}
	case "-I":
		f.jumps[jk]++
	case "-D":
		if f.jumps[jk] == 0 {
			return no
		}
		f.jumps[jk]--
	}
	return nil
}

// Wipe drops every chain and jump, as a firewall reload or a flush would.
func (f *Fake) Wipe() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chains = map[string][]string{}
	f.jumps = map[string]int{}
}
