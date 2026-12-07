package joinproto

import (
	"crypto/mldsa"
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
	// HeaderSignature carries the base64 ML-DSA-65 signature.
	HeaderSignature = "X-Scav-Signature"

	// SignContext is the ML-DSA context of every request signature.
	SignContext = "scav-request-v1"

	// MaxSkew is how far a signing time may be from the verifier's clock.
	MaxSkew = 60 * time.Second
)

var (
	ErrNoSignature  = errors.New("request not signed")
	ErrBadSignature = errors.New("signature not valid")
	ErrStale        = errors.New("signature too old or too new")

	// ErrKeyNotMLDSA65 refuses a public key of the wrong length, such as the
	// 32 byte Ed25519 key of an older install.
	ErrKeyNotMLDSA65 = errors.New("install key is not ML-DSA-65, run scav leave and join again")
)

// keyParams is the parameter set of install keys.
var keyParams = mldsa.MLDSA65()

// GenerateKey makes a new install key.
func GenerateKey() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(keyParams)
}

// NewPrivateKey rebuilds an install key from its 32 byte seed.
func NewPrivateKey(seed []byte) (*mldsa.PrivateKey, error) {
	return mldsa.NewPrivateKey(keyParams, seed)
}

// ParsePublicKey decodes the 1952 byte encoding of an install's public key.
// Any other length is ErrKeyNotMLDSA65.
func ParsePublicKey(b []byte) (*mldsa.PublicKey, error) {
	if len(b) != keyParams.PublicKeySize() {
		return nil, ErrKeyNotMLDSA65
	}
	pub, err := mldsa.NewPublicKey(keyParams, b)
	if err != nil {
		return nil, ErrKeyNotMLDSA65
	}
	return pub, nil
}

// signedBytes is what the signature covers: the time header, the method, the
// path and the hex SHA-256 of the body, one per line.
func signedBytes(ts, method, path string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(ts + "\n" + method + "\n" + path + "\n" + hex.EncodeToString(sum[:]))
}

// Sign returns the headers that sign a request with priv at now. path is the
// request's URL path without the query, as the server sees it in
// r.URL.EscapedPath().
// If signing fails the headers carry no signature, and the server refuses the
// request.
func Sign(priv *mldsa.PrivateKey, method, path string, body []byte, now time.Time) http.Header {
	ts := now.UTC().Format(time.RFC3339)
	h := http.Header{}
	h.Set(HeaderTime, ts)
	if priv == nil {
		return h
	}
	sig, err := priv.Sign(nil, signedBytes(ts, method, path, body), &mldsa.Options{Context: SignContext})
	if err != nil {
		return h
	}
	h.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	return h
}

// Verify checks that h signs method, path and body with the private half of pub,
// at a time no more than MaxSkew from now.
// pub must be an ML-DSA-65 key.
func Verify(pub *mldsa.PublicKey, h http.Header, method, path string, body []byte, now time.Time) error {
	if pub == nil || pub.Parameters() != keyParams {
		return ErrBadSignature
	}
	ts, sig64 := h.Get(HeaderTime), h.Get(HeaderSignature)
	if ts == "" || sig64 == "" {
		return ErrNoSignature
	}
	sig, err := base64.StdEncoding.DecodeString(sig64)
	if err != nil || len(sig) != keyParams.SignatureSize() {
		return ErrBadSignature
	}
	at, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return ErrBadSignature
	}
	if d := now.Sub(at); d > MaxSkew || d < -MaxSkew {
		return ErrStale
	}
	if mldsa.Verify(pub, signedBytes(ts, method, path, body), sig, &mldsa.Options{Context: SignContext}) != nil {
		return ErrBadSignature
	}
	return nil
}
