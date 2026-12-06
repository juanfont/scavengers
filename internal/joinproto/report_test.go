package joinproto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestReportRoundTrip(t *testing.T) {
	in := Report{
		NodeName: "scav-m1-2",
		Phase:    "held",
		Holds:    []string{"owner"},
		GPUs:     2,
		Version:  "v0.2.0",
		Reclaimed: []PodRef{
			{Namespace: "team-a", Name: "train-0", UID: "uid-1"},
		},
		Seq: 7,
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"node_name":"scav-m1-2"`, `"phase":"held"`, `"holds":["owner"]`,
		`"gpus":2`, `"version":"v0.2.0"`, `"reclaimed":[{"namespace":"team-a","name":"train-0","uid":"uid-1"}]`,
		`"seq":7`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("encoded %s, want %s", b, want)
		}
	}
	var out Report
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip got %+v, want %+v", out, in)
	}
}

func TestReportAnswerLivePodsNilAndEmpty(t *testing.T) {
	// nil means the server could not list the pods. It must not come back
	// as an empty list.
	nilB, err := json.Marshal(ReportAnswer{AdminHold: true, AdminNote: "n"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(nilB), `"live_pods":null`) {
		t.Fatalf("encoded %s, want live_pods null", nilB)
	}
	var fromNil ReportAnswer
	if err := json.Unmarshal(nilB, &fromNil); err != nil {
		t.Fatal(err)
	}
	if fromNil.LivePods != nil {
		t.Fatalf("null came back as %#v, want nil", fromNil.LivePods)
	}

	// An empty list means no pods, and it stays an empty list.
	emptyB, err := json.Marshal(ReportAnswer{LivePods: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(emptyB), `"live_pods":[]`) {
		t.Fatalf("encoded %s, want live_pods []", emptyB)
	}
	var fromEmpty ReportAnswer
	if err := json.Unmarshal(emptyB, &fromEmpty); err != nil {
		t.Fatal(err)
	}
	if fromEmpty.LivePods == nil || len(fromEmpty.LivePods) != 0 {
		t.Fatalf("[] came back as %#v, want empty non-nil", fromEmpty.LivePods)
	}

	// Pods round trip.
	fullB, err := json.Marshal(ReportAnswer{AdminHold: false, AdminNote: "", LivePods: []string{"uid-1"}})
	if err != nil {
		t.Fatal(err)
	}
	var full ReportAnswer
	if err := json.Unmarshal(fullB, &full); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(full.LivePods, []string{"uid-1"}) {
		t.Fatalf("pods came back as %#v", full.LivePods)
	}
	for _, want := range []string{`"admin_hold":false`, `"admin_note":""`} {
		if !strings.Contains(string(fullB), want) {
			t.Errorf("encoded %s, want %s", fullB, want)
		}
	}
}

func TestReportSigned(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"node_name":"scav-m1-2","seq":7}`)
	h := Sign(priv, "POST", ReportPath, body, now)

	if err := Verify(pub, h, "POST", ReportPath, body, now); err != nil {
		t.Fatalf("valid report signature refused: %v", err)
	}
	if err := Verify(pub, h, "POST", ReportPath, []byte(`{"node_name":"scav-m1-2","seq":8}`), now); err == nil {
		t.Fatal("changed report body accepted")
	}
	if err := Verify(pub, h, "POST", ReportPath, body, now.Add(61*time.Second)); err == nil {
		t.Fatal("61 s old report accepted")
	}
}

func TestReportConstants(t *testing.T) {
	if ReportPath != "/v1/report" {
		t.Fatalf("ReportPath = %q", ReportPath)
	}
	if AgentAPIPort != 7443 {
		t.Fatalf("AgentAPIPort = %d", AgentAPIPort)
	}
}
