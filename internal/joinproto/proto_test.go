package joinproto

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignVerify(t *testing.T) {
	priv := newKey(t)
	pub := priv.PublicKey()
	otherPub := newKey(t).PublicKey()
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

	if err := Verify(pub, nil, "POST", "/api/enrol", body, now); err == nil {
		t.Fatal("missing headers accepted")
	}
	if err := Verify(nil, h, "POST", "/api/enrol", body, now); err == nil {
		t.Fatal("nil key accepted")
	}
}

// One byte changed in the body, the path or the method breaks the signature.
func TestVerifyOneByteChanged(t *testing.T) {
	priv := newKey(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"hello":"world"}`)
	h := Sign(priv, "POST", "/api/enrol", body, now)

	flip := func(s string) string {
		b := []byte(s)
		b[len(b)-1] ^= 1
		return string(b)
	}
	cases := []struct{ name, method, path, body string }{
		{"body", "POST", "/api/enrol", flip(string(body))},
		{"path", "POST", flip("/api/enrol"), string(body)},
		{"method", flip("POST"), "/api/enrol", string(body)},
	}
	for _, c := range cases {
		if err := Verify(priv.PublicKey(), h, c.method, c.path, []byte(c.body), now); !errors.Is(err, ErrBadSignature) {
			t.Errorf("%s changed: %v, want ErrBadSignature", c.name, err)
		}
	}
}

// A signature made with another context is not a request signature.
func TestVerifyOtherContext(t *testing.T) {
	priv := newKey(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	body := []byte(`{"hello":"world"}`)
	h := Sign(priv, "POST", "/api/enrol", body, now)

	sig, err := priv.Sign(nil, signedBytes(h.Get(HeaderTime), "POST", "/api/enrol", body), &mldsa.Options{Context: "scav-release-v1"})
	if err != nil {
		t.Fatal(err)
	}
	h.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	if err := Verify(priv.PublicKey(), h, "POST", "/api/enrol", body, now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("other context: %v, want ErrBadSignature", err)
	}
}

// A signature of the wrong length is refused before it is checked.
func TestVerifyWrongSignatureLength(t *testing.T) {
	priv := newKey(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	h := Sign(priv, "POST", "/api/enrol", nil, now)
	sig, err := base64.StdEncoding.DecodeString(h.Get(HeaderSignature))
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != mldsa.MLDSA65SignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(sig), mldsa.MLDSA65SignatureSize)
	}
	for _, n := range []int{64, len(sig) - 1, len(sig) + 1} {
		h.Set(HeaderSignature, base64.StdEncoding.EncodeToString(append(sig[:0:0], make([]byte, n)...)))
		if err := Verify(priv.PublicKey(), h, "POST", "/api/enrol", nil, now); !errors.Is(err, ErrBadSignature) {
			t.Errorf("signature of %d bytes: %v, want ErrBadSignature", n, err)
		}
	}
}

func TestParsePublicKey(t *testing.T) {
	priv := newKey(t)
	pub, err := ParsePublicKey(priv.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Equal(priv.PublicKey()) {
		t.Fatal("parsed key differs")
	}
	if len(pub.Bytes()) != 1952 {
		t.Fatalf("public key is %d bytes, want 1952", len(pub.Bytes()))
	}
	// A 32 byte key is an Ed25519 key from an older install.
	for _, n := range []int{0, 32, 1951, 1953, mldsa.MLDSA87PublicKeySize} {
		_, err := ParsePublicKey(make([]byte, n))
		if !errors.Is(err, ErrKeyNotMLDSA65) {
			t.Errorf("key of %d bytes: %v, want ErrKeyNotMLDSA65", n, err)
		}
	}
	if ErrKeyNotMLDSA65.Error() != "install key is not ML-DSA-65, run scav leave and join again" {
		t.Fatalf("message %q", ErrKeyNotMLDSA65)
	}
}

// Verify refuses a key of another parameter set.
func TestVerifyOtherParameterSet(t *testing.T) {
	priv := newKey(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	h := Sign(priv, "POST", "/api/enrol", nil, now)
	k87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(k87.PublicKey(), h, "POST", "/api/enrol", nil, now); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("ML-DSA-87 key: %v, want ErrBadSignature", err)
	}
}

func TestPrivateKeyFromSeed(t *testing.T) {
	priv := newKey(t)
	seed := priv.Bytes()
	if len(seed) != 32 {
		t.Fatalf("seed is %d bytes", len(seed))
	}
	again, err := NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Equal(priv) {
		t.Fatal("key from seed differs")
	}
	if _, err := NewPrivateKey(make([]byte, 64)); err == nil {
		t.Fatal("64 byte seed accepted")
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
