package joinproto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"
)

const (
	// HeaderTime carries the signing time, RFC 3339 in UTC.
	HeaderTime = "X-Scav-Time"
	// HeaderSignature carries the base64 Ed25519 signature.
	HeaderSignature = "X-Scav-Signature"

	// MaxSkew is how far a signing time may be from the verifier's clock.
	MaxSkew = 60 * time.Second
)

var (
	ErrNoSignature  = errors.New("request not signed")
	ErrBadSignature = errors.New("signature not valid")
	ErrStale        = errors.New("signature too old or too new")
)

// signedBytes is what the signature covers: the time header, the method, the
// path and the hex SHA-256 of the body, one per line.
func signedBytes(ts, method, path string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(ts + "\n" + method + "\n" + path + "\n" + hex.EncodeToString(sum[:]))
}

// Sign returns the headers that sign a request with priv at now. path is the
// request's URL path without the query, as the server sees it in
// r.URL.EscapedPath().
func Sign(priv ed25519.PrivateKey, method, path string, body []byte, now time.Time) http.Header {
	ts := now.UTC().Format(time.RFC3339)
	sig := ed25519.Sign(priv, signedBytes(ts, method, path, body))
	h := http.Header{}
	h.Set(HeaderTime, ts)
	h.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	return h
}

// Verify checks that h signs method, path and body with the private half of pub,
// at a time no more than MaxSkew from now.
func Verify(pub ed25519.PublicKey, h http.Header, method, path string, body []byte, now time.Time) error {
	if len(pub) != ed25519.PublicKeySize {
		return ErrBadSignature
	}
	ts, sig64 := h.Get(HeaderTime), h.Get(HeaderSignature)
	if ts == "" || sig64 == "" {
		return ErrNoSignature
	}
	sig, err := base64.StdEncoding.DecodeString(sig64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	at, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return ErrBadSignature
	}
	if d := now.Sub(at); d > MaxSkew || d < -MaxSkew {
		return ErrStale
	}
	if !ed25519.Verify(pub, signedBytes(ts, method, path, body), sig) {
		return ErrBadSignature
	}
	return nil
}
