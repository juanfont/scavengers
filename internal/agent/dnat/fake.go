package dnat

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
)

// Fake is an Iptables for tests that knows only the agent's rule.
type Fake struct {
	mu    sync.Mutex
	n     int
	err   error
	calls []string
}

// NewFake returns a Fake with no rule in place.
func NewFake() *Fake { return &Fake{} }

// Run implements Iptables.
func (f *Fake) Run(_ context.Context, a ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, strings.Join(a, " "))
	if f.err != nil {
		return f.err
	}
	if len(a) < 4 || !slices.Equal(a[4:], rule) || a[0] != "-t" || a[1] != "nat" || a[3] != "OUTPUT" {
		return errors.New("fake iptables: unknown rule")
	}
	switch a[2] {
	case "-C":
		if f.n == 0 {
			return &exitError{code: 1, msg: "Bad rule"}
		}
	case "-I", "-A":
		f.n++
	case "-D":
		if f.n == 0 {
			return &exitError{code: 1, msg: "Bad rule"}
		}
		f.n--
	default:
		return errors.New("fake iptables: unknown operation " + a[2])
	}
	return nil
}

// Insert adds the rule as someone else would.
func (f *Fake) Insert() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
}

// Flush removes every copy of the rule, as someone else would.
func (f *Fake) Flush() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n = 0
}

// Present reports whether the rule is in place.
func (f *Fake) Present() bool { return f.Count() > 0 }

// Count is how many copies of the rule are in place.
func (f *Fake) Count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

// SetErr makes every call fail with err, or work again with nil.
func (f *Fake) SetErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// Calls lists every call's arguments, each joined by spaces.
func (f *Fake) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}
