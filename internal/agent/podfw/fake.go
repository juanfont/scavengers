package podfw

import (
	"context"
	"strings"
	"sync"
)

// Fake is a Runner for tests. It records every call, as "v4 " or "v6 "
// followed by the arguments, and keeps a model of the chain and the jumps
// so checks, inserts and deletes answer as iptables does.
type Fake struct {
	mu  sync.Mutex
	err error
	// restoreErr fails Restore only. A failed restore changes nothing.
	restoreErr error
	calls      []string
	restores   []string
	// chains and jumps are keyed by family and name.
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

// Restore implements Runner. It reads the filter table input the package
// writes: a chain line resets the chain and each -A line adds a rule to it.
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
	for _, l := range strings.Split(in, "\n") {
		if r, ok := strings.CutPrefix(l, "-A "+Chain+" "); ok {
			rules = append(rules, r)
		}
	}
	f.chains[k] = rules
	return nil
}

// Calls returns every call made.
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// Jumps returns how many jumps to the chain INPUT or FORWARD has, per family.
func (f *Fake) Jumps(v6 bool, from string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.jumps[fam(v6)+" "+from]
}

// Rules returns the chain's rules, as the arguments after -A and the chain.
func (f *Fake) Rules(v6 bool) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.chains[fam(v6)]...)
}

// HasChain reports whether the chain exists.
func (f *Fake) HasChain(v6 bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.chains[fam(v6)]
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
	k := fam(v6)
	// Every call is -t filter <op> <chain> ...
	op, chain, rest := a[2], a[3], a[4:]
	if chain == Chain {
		switch op {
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
