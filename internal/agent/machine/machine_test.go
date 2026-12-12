package machine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gate"
	"github.com/juanfont/scavengers/internal/agent/state"
)

type fixture struct {
	t    *testing.T
	path string
	now  time.Time
	g    *gate.Gate
	m    *Machine
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, path: filepath.Join(t.TempDir(), "state.json"), now: time.Unix(1_000_000, 0)}
	f.restart()
	return f
}

// restart builds a new gate and machine on the same state file.
func (f *fixture) restart() {
	f.t.Helper()
	f.g = gate.New()
	m, err := New(f.path, f.g, func() time.Time { return f.now })
	if err != nil {
		f.t.Fatal(err)
	}
	f.m = m
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) wantPhase(p state.Phase, open bool) {
	f.t.Helper()
	if got := f.m.Phase(false); got != p {
		f.t.Fatalf("phase = %s, want %s", got, p)
	}
	if f.g.IsOpen() != open {
		f.t.Fatalf("gate open = %v, want %v", f.g.IsOpen(), open)
	}
}

func TestStartsShutUntilStart(t *testing.T) {
	f := newFixture(t)
	if f.g.IsOpen() {
		t.Fatal("gate open after New")
	}
	f.m.Start()
	f.wantPhase(state.Lending, true)
}

func TestCorruptStateQuarantines(t *testing.T) {
	for _, content := range []string{"{not json", "null"} {
		f := newFixture(t)
		must(t, os.WriteFile(f.path, []byte(content), 0o600))
		f.restart()
		f.m.Start()
		if _, ok := f.m.Snapshot().Holds[state.UnknownState]; !ok {
			t.Fatalf("%q: no UnknownState hold", content)
		}
		f.wantPhase(state.Quarantined, false)
		s, err := state.Load(f.path)
		must(t, err)
		if _, ok := s.Holds[state.UnknownState]; !ok {
			t.Fatalf("%q: hold not persisted", content)
		}
	}
}

func TestHoldPersistsBeforeGateShuts(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	must(t, f.m.SetHold(state.Admin, "maintenance"))
	s, err := state.Load(f.path)
	must(t, err)
	if h, ok := s.Holds[state.Admin]; !ok || h.Note != "maintenance" {
		t.Fatalf("persisted holds = %+v", s.Holds)
	}
	f.wantPhase(state.Quarantined, false)
}

func TestSaveFailureOnShutStillShuts(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := newFixture(t)
	f.m.Start()
	dir := filepath.Dir(f.path)
	must(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if err := f.m.SetHold(state.Admin, ""); err == nil {
		t.Fatal("want error")
	}
	if f.g.IsOpen() {
		t.Fatal("gate open after failed shutting save")
	}
}

func TestSaveFailureOnOpenKeepsShut(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := newFixture(t)
	must(t, f.m.SetHold(state.Admin, ""))
	f.m.Start()
	dir := filepath.Dir(f.path)
	must(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	if err := f.m.ClearHold(state.Admin); err == nil {
		t.Fatal("want error")
	}
	if f.g.IsOpen() {
		t.Fatal("gate opened despite failed save")
	}
	if _, ok := f.m.Snapshot().Holds[state.Admin]; !ok {
		t.Fatal("hold dropped in memory despite failed save")
	}
}

func TestLastSessionEndsIntoCooldown(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	a, err := f.m.BeginSession()
	must(t, err)
	b, err := f.m.BeginSession()
	must(t, err)
	if a == b {
		t.Fatal("session ids not unique")
	}
	f.wantPhase(state.OwnerHeld, false)
	must(t, f.m.EndSession(a))
	f.wantPhase(state.OwnerHeld, false)
	must(t, f.m.EndSession(b))
	f.wantPhase(state.Cooldown, false)
	if got := f.m.Snapshot().CooldownUntil; !got.Equal(f.now.Add(10 * time.Minute)) {
		t.Fatalf("CooldownUntil = %v", got)
	}
	f.now = f.now.Add(10 * time.Minute)
	f.m.Tick()
	f.wantPhase(state.Lending, true)
}

func TestEndUnknownSession(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	_, err := f.m.BeginSession()
	must(t, err)
	if err := f.m.EndSession("nope"); err == nil {
		t.Fatal("want error")
	}
	f.wantPhase(state.OwnerHeld, false)
}

func TestRestartKeepsOwnerHold(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	_, err := f.m.BeginSession()
	must(t, err)
	f.restart()
	f.m.Start()
	f.wantPhase(state.OwnerHeld, false)
	// Sessions are gone, but the hold stays until release.
	f.m.Tick()
	f.wantPhase(state.OwnerHeld, false)
	must(t, f.m.Release())
	f.wantPhase(state.Cooldown, false)
}

func TestRestartMidCooldownKeepsDeadline(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	id, err := f.m.BeginSession()
	must(t, err)
	must(t, f.m.EndSession(id))
	want := f.m.Snapshot().CooldownUntil
	f.now = f.now.Add(4 * time.Minute)
	f.restart()
	f.m.Start()
	if got := f.m.Snapshot().CooldownUntil; !got.Equal(want) {
		t.Fatalf("CooldownUntil = %v, want %v", got, want)
	}
	f.wantPhase(state.Cooldown, false)
	f.now = want
	f.m.Tick()
	f.wantPhase(state.Lending, true)
}

func TestOtherHoldBlocksCooldownExit(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	id, err := f.m.BeginSession()
	must(t, err)
	must(t, f.m.EndSession(id))
	must(t, f.m.SetHold(state.Admin, ""))
	f.now = f.now.Add(11 * time.Minute)
	f.m.Tick()
	f.wantPhase(state.Quarantined, false)
}

func TestClearingOneHoldKeepsOthers(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	must(t, f.m.SetHold(state.Admin, ""))
	must(t, f.m.SetHold(state.Pause, ""))
	must(t, f.m.ClearHold(state.Admin))
	f.wantPhase(state.Quarantined, false)
	must(t, f.m.ClearHold(state.Pause))
	f.wantPhase(state.Lending, true)
}

func TestHostJobs(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	must(t, f.m.SetHostJobs([]state.HostJob{{PID: 5, StartTime: 9}}))
	f.wantPhase(state.OwnerHeld, false)
	if h := f.m.Snapshot().Holds[state.Owner]; h.Note != "host job" {
		t.Fatalf("note = %q", h.Note)
	}
	must(t, f.m.SetHostJobs(nil))
	f.wantPhase(state.Cooldown, false)
}

func TestHostJobsEndKeepsHeldWhileSession(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	_, err := f.m.BeginSession()
	must(t, err)
	must(t, f.m.SetHostJobs([]state.HostJob{{PID: 5}}))
	must(t, f.m.SetHostJobs(nil))
	f.wantPhase(state.OwnerHeld, false)
}

func TestEmptyHostJobsDoNotClearPersistedOwnerHold(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	_, err := f.m.BeginSession()
	must(t, err)
	f.restart()
	f.m.Start()
	must(t, f.m.SetHostJobs(nil))
	f.wantPhase(state.OwnerHeld, false)
}

func TestReleaseDropsEverything(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	_, err := f.m.BeginSession()
	must(t, err)
	must(t, f.m.SetHostJobs([]state.HostJob{{PID: 5}}))
	must(t, f.m.Release())
	s := f.m.Snapshot()
	if len(s.HostJobs) != 0 || len(s.Holds) != 0 {
		t.Fatalf("state = %+v", s)
	}
	f.wantPhase(state.Cooldown, false)
}

func TestMutationsBeforeStartDoNotOpen(t *testing.T) {
	f := newFixture(t)
	must(t, f.m.SetHold(state.Admin, ""))
	must(t, f.m.ClearHold(state.Admin))
	f.m.Tick()
	if f.g.IsOpen() {
		t.Fatal("gate opened before Start")
	}
}

func TestNewSessionAfterRestartKeepsCarriedHold(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	_, err := f.m.BeginSession()
	must(t, err)
	f.restart()
	f.m.Start()
	id, err := f.m.BeginSession()
	must(t, err)
	must(t, f.m.EndSession(id))
	f.wantPhase(state.OwnerHeld, false)
	must(t, f.m.Release())
	f.wantPhase(state.Cooldown, false)
}

func (f *fixture) breakDir() {
	f.t.Helper()
	if os.Geteuid() == 0 {
		f.t.Skip("root ignores directory permissions")
	}
	dir := filepath.Dir(f.path)
	must(f.t, os.Chmod(dir, 0o500))
	f.t.Cleanup(func() { os.Chmod(dir, 0o700) })
}

func (f *fixture) wantStillHeldAfterCooldown() {
	f.t.Helper()
	f.wantPhase(state.OwnerHeld, false)
	f.now = f.now.Add(11 * time.Minute)
	f.m.Tick()
	f.wantPhase(state.OwnerHeld, false)
}

func TestSaveFailureInEndSessionStaysHeld(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	id, err := f.m.BeginSession()
	must(t, err)
	f.breakDir()
	if err := f.m.EndSession(id); err == nil {
		t.Fatal("want error")
	}
	f.wantStillHeldAfterCooldown()
}

func TestSaveFailureInReleaseStaysHeld(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	_, err := f.m.BeginSession()
	must(t, err)
	f.breakDir()
	if err := f.m.Release(); err == nil {
		t.Fatal("want error")
	}
	f.wantStillHeldAfterCooldown()
}

func TestGateReopensAfterSaveRecovers(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	f.breakDir()
	if err := f.m.SetHold(state.Admin, ""); err == nil {
		t.Fatal("want error")
	}
	must(t, os.Chmod(filepath.Dir(f.path), 0o700))
	must(t, f.m.ClearHold(state.Admin))
	f.wantPhase(state.Lending, true)
}

func TestRestartHostJobHoldClearsWhenJobsEnd(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	must(t, f.m.SetHostJobs([]state.HostJob{{PID: 5, StartTime: 9}}))
	f.restart()
	f.m.Start()
	f.wantPhase(state.OwnerHeld, false)
	must(t, f.m.SetHostJobs(nil))
	f.wantPhase(state.Cooldown, false)
}

func TestHoldOwnerSurvivesSessions(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	must(t, f.m.HoldOwner("reclaim"))
	f.wantPhase(state.OwnerHeld, false)
	id, err := f.m.BeginSession()
	must(t, err)
	must(t, f.m.EndSession(id))
	f.wantStillHeldAfterCooldown()
	must(t, f.m.Release())
	f.wantPhase(state.Cooldown, false)
}

func TestHoldOwnerOverHostJobsSurvivesJobsEndingAndRestart(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	must(t, f.m.SetHostJobs([]state.HostJob{{PID: 5, StartTime: 9}}))
	must(t, f.m.HoldOwner("reclaim"))
	must(t, f.m.SetHostJobs(nil))
	f.wantPhase(state.OwnerHeld, false)

	must(t, f.m.SetHostJobs([]state.HostJob{{PID: 6, StartTime: 9}}))
	f.restart()
	f.m.Start()
	must(t, f.m.SetHostJobs(nil))
	f.wantStillHeldAfterCooldown()
	must(t, f.m.Release())
	f.wantPhase(state.Cooldown, false)
}

// A session that begins under a host-job hold makes the hold a session
// hold, so a restart, which loses the session, keeps it until release.
func TestSessionOverHostJobHoldCarriedAcrossRestart(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	must(t, f.m.SetHostJobs([]state.HostJob{{PID: 5, StartTime: 9}}))
	since := f.m.Snapshot().Holds[state.Owner].Since
	f.now = f.now.Add(time.Minute)
	_, err := f.m.BeginSession()
	must(t, err)
	if h := f.m.Snapshot().Holds[state.Owner]; h.Note != "session" || !h.Since.Equal(since) {
		t.Fatalf("owner hold after BeginSession = %+v, want note session since %v", h, since)
	}
	f.restart()
	f.m.Start()
	must(t, f.m.SetHostJobs(nil))
	f.wantStillHeldAfterCooldown()
	must(t, f.m.Release())
	f.wantPhase(state.Cooldown, false)
}

// When the last session ends while host jobs still run, the hold is a
// host-job hold again, so it clears when they end, even after a restart.
func TestSessionEndsUnderHostJobsBackToHostJobHold(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	must(t, f.m.SetHostJobs([]state.HostJob{{PID: 5, StartTime: 9}}))
	id, err := f.m.BeginSession()
	must(t, err)
	must(t, f.m.EndSession(id))
	if h := f.m.Snapshot().Holds[state.Owner]; h.Note != "host job" {
		t.Fatalf("owner hold after the session = %+v", h)
	}
	f.restart()
	f.m.Start()
	f.wantPhase(state.OwnerHeld, false)
	must(t, f.m.SetHostJobs(nil))
	f.wantPhase(state.Cooldown, false)
}

// A corrupt state file is kept as <state>.corrupt before it is replaced,
// overwriting an older one.
func TestCorruptStateKeptAside(t *testing.T) {
	f := newFixture(t)
	must(t, os.WriteFile(f.path+".corrupt", []byte("older"), 0o600))
	must(t, os.WriteFile(f.path, []byte("{not json"), 0o600))
	f.restart()
	got, err := os.ReadFile(f.path + ".corrupt")
	must(t, err)
	if string(got) != "{not json" {
		t.Fatalf("%s.corrupt = %q", filepath.Base(f.path), got)
	}
	s, err := state.Load(f.path)
	must(t, err)
	if _, ok := s.Holds[state.UnknownState]; !ok {
		t.Fatalf("replacement holds = %+v", s.Holds)
	}
}

func TestSetAdmin(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	must(t, f.m.SetAdmin(true, "maintenance"))
	s, err := state.Load(f.path)
	must(t, err)
	h, ok := s.Holds[state.Admin]
	if !ok || h.Note != "maintenance" {
		t.Fatalf("persisted holds = %+v", s.Holds)
	}
	f.wantPhase(state.Quarantined, false)

	// Already on: nothing changes, not even the note.
	f.now = f.now.Add(time.Minute)
	must(t, f.m.SetAdmin(true, "other"))
	if got := f.m.Snapshot().Holds[state.Admin]; got.Note != h.Note || !got.Since.Equal(h.Since) {
		t.Fatalf("admin hold changed to %+v, want %+v", got, h)
	}

	// Clearing Admin leaves every other hold.
	must(t, f.m.SetHold(state.Pause, "paused"))
	must(t, f.m.SetAdmin(false, ""))
	s, err = state.Load(f.path)
	must(t, err)
	if _, ok := s.Holds[state.Admin]; ok {
		t.Fatal("admin hold still persisted")
	}
	if _, ok := s.Holds[state.Pause]; !ok {
		t.Fatal("clearing admin dropped pause")
	}
	f.wantPhase(state.Quarantined, false)
	must(t, f.m.ClearHold(state.Pause))
	f.wantPhase(state.Lending, true)
}

func TestSetAdminOffSaveFailureKeepsShut(t *testing.T) {
	f := newFixture(t)
	must(t, f.m.SetAdmin(true, ""))
	f.m.Start()
	f.breakDir()
	if err := f.m.SetAdmin(false, ""); err == nil {
		t.Fatal("want error")
	}
	if f.g.IsOpen() {
		t.Fatal("gate opened despite failed save")
	}
	if _, ok := f.m.Snapshot().Holds[state.Admin]; !ok {
		t.Fatal("admin hold dropped in memory despite failed save")
	}
}

func TestExchangedPersistedAtMostOncePerMinute(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	t0 := f.now
	must(t, f.m.Exchanged(t0))
	onDisk := func() time.Time {
		s, err := state.Load(f.path)
		must(t, err)
		return s.LastExchange
	}
	if !onDisk().Equal(t0) {
		t.Fatalf("first exchange not persisted: %v", onDisk())
	}
	must(t, f.m.Exchanged(t0.Add(5*time.Second)))
	if !onDisk().Equal(t0) {
		t.Fatalf("exchange 5 s later persisted: %v", onDisk())
	}
	if got := f.m.Snapshot().LastExchange; !got.Equal(t0.Add(5 * time.Second)) {
		t.Fatalf("in memory = %v", got)
	}
	// Any other save carries the latest exchange.
	must(t, f.m.SetHold(state.Pause, ""))
	if !onDisk().Equal(t0.Add(5 * time.Second)) {
		t.Fatalf("hold save did not carry the exchange: %v", onDisk())
	}
	must(t, f.m.Exchanged(t0.Add(70*time.Second)))
	if !onDisk().Equal(t0.Add(70 * time.Second)) {
		t.Fatalf("exchange a minute later not persisted: %v", onDisk())
	}
	f.restart()
	if got := f.m.Snapshot().LastExchange; !got.Equal(t0.Add(70 * time.Second)) {
		t.Fatalf("after restart = %v", got)
	}
}

// TestMarkIfSilent checks a long silence sets NeedsReconcile and nothing
// else: no hold, the same phase, the gate still open. The control plane
// being down must kill nothing.
func TestMarkIfSilent(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	start := f.now
	after := 5 * time.Minute

	// No exchange yet: the start is the reference.
	f.now = start.Add(4 * time.Minute)
	set, err := f.m.MarkIfSilent(after, start)
	must(t, err)
	if set {
		t.Fatal("marked 4 min after start")
	}
	must(t, f.m.Exchanged(f.now))
	f.now = f.now.Add(4 * time.Minute)
	if set, _ := f.m.MarkIfSilent(after, start); set {
		t.Fatal("marked 4 min after an exchange")
	}
	f.now = f.now.Add(time.Minute)
	set, err = f.m.MarkIfSilent(after, start)
	must(t, err)
	if !set {
		t.Fatal("not marked 5 min after the last exchange")
	}
	s, err := state.Load(f.path)
	must(t, err)
	if !s.NeedsReconcile {
		t.Fatal("NeedsReconcile not persisted")
	}
	if len(s.Holds) != 0 {
		t.Fatalf("silence set holds %v", s.Holds)
	}
	f.wantPhase(state.Lending, true)
	if set, _ := f.m.MarkIfSilent(after, start); set {
		t.Fatal("marked twice")
	}
}

// A LastExchange in the future, as after the clock went back, counts from
// now instead of holding off silence detection until the clock catches up.
func TestMarkIfSilentFutureExchange(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	start := f.now
	after := 5 * time.Minute
	must(t, f.m.Exchanged(start.Add(time.Hour)))

	if set, _ := f.m.MarkIfSilent(after, start); set {
		t.Fatal("marked at once")
	}
	f.now = start.Add(4 * time.Minute)
	if set, _ := f.m.MarkIfSilent(after, start); set {
		t.Fatal("marked 4 min after the clamp")
	}
	f.now = start.Add(5 * time.Minute)
	set, err := f.m.MarkIfSilent(after, start)
	must(t, err)
	if !set {
		t.Fatal("not marked 5 min after a LastExchange in the future was clamped")
	}
}

// An exchange earlier than the one on disk, as after the clock went back, is
// written at once, so the future value does not stay on disk.
func TestExchangedBeforeSavedPersisted(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	must(t, f.m.Exchanged(f.now.Add(time.Hour)))
	must(t, f.m.Exchanged(f.now))
	s, err := state.Load(f.path)
	must(t, err)
	if !s.LastExchange.Equal(f.now) {
		t.Fatalf("on disk %v, want %v", s.LastExchange, f.now)
	}
}

func (f *fixture) needsReconcile() bool {
	f.t.Helper()
	s, err := state.Load(f.path)
	must(f.t, err)
	if s.NeedsReconcile != f.m.Snapshot().NeedsReconcile {
		f.t.Fatal("NeedsReconcile differs between disk and memory")
	}
	return s.NeedsReconcile
}

func (f *fixture) markSilent() {
	f.t.Helper()
	f.now = f.now.Add(time.Hour)
	set, err := f.m.MarkIfSilent(time.Minute, f.now.Add(-time.Hour))
	must(f.t, err)
	if !set {
		f.t.Fatal("not marked")
	}
}

func TestReconcileNilLiveKeepsFlag(t *testing.T) {
	called := false
	f := newFixture(t)
	f.withOptions(WithOrphans(func(context.Context, map[string]bool) error {
		called = true
		return nil
	}))
	f.m.Start()
	f.markSilent()
	if err := f.m.Reconcile(context.Background(), nil); err == nil {
		t.Fatal("want error for a nil live list")
	}
	if called {
		t.Fatal("orphans killed without a live list")
	}
	if !f.needsReconcile() {
		t.Fatal("flag cleared without a live list")
	}
	f.wantPhase(state.Lending, true)
}

func TestReconcileClearsFlag(t *testing.T) {
	var got map[string]bool
	f := newFixture(t)
	f.withOptions(WithOrphans(func(_ context.Context, live map[string]bool) error {
		got = live
		return nil
	}))
	f.m.Start()
	// Without the flag nothing runs.
	must(t, f.m.Reconcile(context.Background(), map[string]bool{}))
	if got != nil {
		t.Fatal("reconciled without the flag")
	}
	f.markSilent()
	must(t, f.m.Reconcile(context.Background(), map[string]bool{"uid-a": true}))
	if !got["uid-a"] {
		t.Fatalf("orphans got live %v", got)
	}
	if f.needsReconcile() {
		t.Fatal("flag still set")
	}
	f.wantPhase(state.Lending, true)
}

func TestReconcileFailureSetsVerifyFailed(t *testing.T) {
	fail := errors.New("pid 7 still on gpu")
	f := newFixture(t)
	f.withOptions(WithOrphans(func(context.Context, map[string]bool) error { return fail }))
	f.m.Start()
	f.markSilent()
	if err := f.m.Reconcile(context.Background(), map[string]bool{}); !errors.Is(err, fail) {
		t.Fatalf("err = %v, want %v", err, fail)
	}
	s, err := state.Load(f.path)
	must(t, err)
	if h, ok := s.Holds[state.VerifyFailed]; !ok || h.Note == "" {
		t.Fatalf("verify-failed not persisted: %+v", s.Holds)
	}
	if !s.NeedsReconcile {
		t.Fatal("flag cleared after a failed verify")
	}
	f.wantPhase(state.Quarantined, false)
}

func TestReconcileNothingKilledKeepsFlagWithoutHold(t *testing.T) {
	fail := fmt.Errorf("%w: list tenants: containerd down", ErrNothingKilled)
	f := newFixture(t)
	f.withOptions(WithOrphans(func(context.Context, map[string]bool) error { return fail }))
	f.m.Start()
	f.markSilent()
	if err := f.m.Reconcile(context.Background(), map[string]bool{}); !errors.Is(err, ErrNothingKilled) {
		t.Fatalf("err = %v, want ErrNothingKilled", err)
	}
	s, err := state.Load(f.path)
	must(t, err)
	if len(s.Holds) != 0 || !s.NeedsReconcile {
		t.Fatalf("holds %v, flag %v, want no hold and the flag", s.Holds, s.NeedsReconcile)
	}
	f.wantPhase(state.Lending, true)
}

func TestReconcileWithoutOrphansKeepsFlag(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	f.markSilent()
	if err := f.m.Reconcile(context.Background(), map[string]bool{}); err == nil {
		t.Fatal("want error without a way to kill orphans")
	}
	if !f.needsReconcile() {
		t.Fatal("flag cleared")
	}
}

func TestCooldownOption(t *testing.T) {
	f := newFixture(t)
	f.withOptions(WithCooldown(30 * time.Second))
	f.m.Start()
	id, err := f.m.BeginSession()
	must(t, err)
	must(t, f.m.EndSession(id))
	f.wantPhase(state.Cooldown, false)
	f.now = f.now.Add(31 * time.Second)
	f.m.Tick()
	f.wantPhase(state.Lending, true)
}

// withOptions rebuilds the machine on the same state file with opts.
func (f *fixture) withOptions(opts ...Option) {
	f.t.Helper()
	f.g = gate.New()
	m, err := New(f.path, f.g, func() time.Time { return f.now }, opts...)
	if err != nil {
		f.t.Fatal(err)
	}
	f.m = m
}

func TestSessionsCounts(t *testing.T) {
	f := newFixture(t)
	f.m.Start()
	if n := f.m.Sessions(); n != 0 {
		t.Fatalf("sessions %d at start", n)
	}
	a, err := f.m.BeginSession()
	must(t, err)
	b, err := f.m.BeginSession()
	must(t, err)
	if n := f.m.Sessions(); n != 2 {
		t.Fatalf("sessions %d, want 2", n)
	}
	must(t, f.m.EndSession(a))
	must(t, f.m.EndSession(b))
	if n := f.m.Sessions(); n != 0 {
		t.Fatalf("sessions %d after both ended", n)
	}
}

// The phase callback runs once on every phase change, cooldown's end
// included, and not when the phase stays the same.
func TestPhaseCallback(t *testing.T) {
	f := newFixture(t)
	var got []state.Phase
	f.withOptions(WithCooldown(30*time.Second), WithPhaseChange(func(p state.Phase) { got = append(got, p) }))
	f.m.Start()
	must(t, f.m.HoldOwner("test"))
	must(t, f.m.HoldOwner("again"))
	must(t, f.m.Release())
	f.m.Tick()
	f.now = f.now.Add(31 * time.Second)
	f.m.Tick()
	f.m.Tick()
	want := []state.Phase{state.Lending, state.OwnerHeld, state.Cooldown, state.Lending}
	if !slices.Equal(got, want) {
		t.Fatalf("phase callbacks %v, want %v", got, want)
	}
}
