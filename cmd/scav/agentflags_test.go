package main

import (
	"strings"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/server/controller"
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

func TestReportIntervalFlag(t *testing.T) {
	for _, bad := range [][]string{{"--report-interval", "0s"}, {"--report-interval", "-5s"}} {
		if _, err := parseAgentFlags(bad); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
	o, err := parseAgentFlags([]string{"--report-interval", "10s"})
	if err != nil {
		t.Fatal(err)
	}
	if w := o.warnings(); len(w) != 1 || !strings.Contains(w[0], "15s") {
		t.Fatalf("warnings %q, want one that names the 15s the server waits", w)
	}
	for _, ok := range []string{"5s", "1s"} {
		o, err := parseAgentFlags([]string{"--report-interval", ok})
		if err != nil {
			t.Fatal(err)
		}
		if w := o.warnings(); len(w) != 0 {
			t.Fatalf("--report-interval %s warns %q", ok, w)
		}
	}
}

func TestServerReportFreshMatches(t *testing.T) {
	if serverReportFresh != controller.ReportFresh {
		t.Fatalf("agent warns about %s, the server waits %s", serverReportFresh, controller.ReportFresh)
	}
}
