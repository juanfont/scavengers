package joinproto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSignVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"hello":"world"}`)
	h := Sign(priv, "POST", "/api/enrol", body, now)

	if h.Get(HeaderTime) == "" || h.Get(HeaderSignature) == "" {
		t.Fatalf("Sign set no headers: %v", h)
	}
	if err := Verify(pub, h, "POST", "/api/enrol", body, now); err != nil {
		t.Fatalf("valid signature refused: %v", err)
	}
	if err := Verify(pub, h, "POST", "/api/enrol", body, now.Add(60*time.Second)); err != nil {
		t.Fatalf("signature 60 s old refused: %v", err)
	}
	if err := Verify(pub, h, "POST", "/api/enrol", []byte(`{"hello":"there"}`), now); err == nil {
		t.Fatal("tampered body accepted")
	}
	if err := Verify(otherPub, h, "POST", "/api/enrol", body, now); err == nil {
		t.Fatal("wrong key accepted")
	}
	if err := Verify(pub, h, "POST", "/api/enrol", body, now.Add(61*time.Second)); err == nil {
		t.Fatal("61 s old signature accepted")
	}
	if err := Verify(pub, h, "POST", "/api/enrol", body, now.Add(-61*time.Second)); err == nil {
		t.Fatal("signature 61 s in the future accepted")
	}

	// The time is covered by the signature: moving it breaks the signature.
	moved := h.Clone()
	moved.Set(HeaderTime, now.Add(time.Second).Format(time.RFC3339))
	if err := Verify(pub, moved, "POST", "/api/enrol", body, now); err == nil {
		t.Fatal("altered time accepted")
	}

	// Method and path are covered too.
	if err := Verify(pub, h, "PUT", "/api/enrol", body, now); err == nil {
		t.Fatal("other method accepted")
	}
	if err := Verify(pub, h, "POST", "/api/other", body, now); err == nil {
		t.Fatal("other path accepted")
	}

	if err := Verify(pub, nil, "POST", "/api/enrol", body, now); err == nil {
		t.Fatal("missing headers accepted")
	}
	if err := Verify(ed25519.PublicKey([]byte("short")), h, "POST", "/api/enrol", body, now); err == nil {
		t.Fatal("malformed key accepted")
	}
}

func TestEnrolResponseControlURLTag(t *testing.T) {
	b, err := json.Marshal(EnrolResponse{ControlURL: "https://hs.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"control_url":"https://hs.example.com"`) {
		t.Fatalf("encoded %s, want control_url", b)
	}
}
