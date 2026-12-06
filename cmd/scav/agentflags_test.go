package main

import (
	"testing"
	"time"
)

func TestCooldownFlag(t *testing.T) {
	o, err := parseAgentFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.cooldown != 10*time.Minute || o.unreconciledAfter != 5*time.Minute {
		t.Fatalf("defaults cooldown %s, unreconciled-after %s", o.cooldown, o.unreconciledAfter)
	}
	o, err = parseAgentFlags([]string{"--cooldown", "30s", "--unreconciled-after", "2m"})
	if err != nil {
		t.Fatal(err)
	}
	if o.cooldown != 30*time.Second || o.unreconciledAfter != 2*time.Minute {
		t.Fatalf("cooldown %s, unreconciled-after %s", o.cooldown, o.unreconciledAfter)
	}
	cfg := o.config()
	if cfg.Cooldown != 30*time.Second || cfg.UnreconciledAfter != 2*time.Minute {
		t.Fatalf("config cooldown %s, unreconciled-after %s", cfg.Cooldown, cfg.UnreconciledAfter)
	}
	for _, bad := range [][]string{{"--cooldown", "0s"}, {"--unreconciled-after", "-1m"}} {
		if _, err := parseAgentFlags(bad); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
}
