// Package session holds the login the scav CLI keeps between commands, and
// refreshes it. scav token and scav run both use it.
package session

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// refreshWindow is how close to expiry an ID token is refreshed.
const refreshWindow = 60 * time.Second

// File is the session on disk.
type File struct {
	Server string `json:"server"`
	// CA is the PEM the portal and the API proxy are checked against, on top
	// of the system's roots. It is the content, not the path, so the session
	// works after the original file is gone.
	CA           string    `json:"ca"`
	Issuer       string    `json:"issuer"`
	ClientID     string    `json:"client_id"`
	IDToken      string    `json:"id_token"`
	RefreshToken string    `json:"refresh_token"`
	Expiry       time.Time `json:"expiry"`
}

// Path is $XDG_CONFIG_HOME/scav/token.json, or ~/.config/scav/token.json.
func Path() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "scav", "token.json"), nil
}

// Load reads the session. It refuses a file that others can read. A missing
// file is an error that satisfies errors.Is(err, os.ErrNotExist).
func Load() (*File, error) {
	p, err := Path()
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("token file %s must be 0600", p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("token file %s: %w", p, err)
	}
	return &f, nil
}

// Save writes the session 0600 through a temp file and a rename.
func (f *File) Save() error {
	p, err := Path()
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// HTTPClient trusts the system's roots and, if given, the PEM in ca.
func HTTPClient(ca string) (*http.Client, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if ca != "" && !pool.AppendCertsFromPEM([]byte(ca)) {
		return nil, errors.New("the CA file holds no certificate")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}, nil
}

// Fresh returns the ID token, refreshing it first when less than 60 seconds
// remain. The new tokens are saved. It never prompts.
func (f *File) Fresh(ctx context.Context) (string, time.Time, error) {
	if time.Until(f.Expiry) >= refreshWindow {
		return f.IDToken, f.Expiry, nil
	}
	if f.RefreshToken == "" {
		return "", time.Time{}, errors.New("no refresh token")
	}
	hc, err := HTTPClient(f.CA)
	if err != nil {
		return "", time.Time{}, err
	}
	ctx = oidc.ClientContext(ctx, hc)
	prov, err := oidc.NewProvider(ctx, f.Issuer)
	if err != nil {
		return "", time.Time{}, err
	}
	conf := &oauth2.Config{ClientID: f.ClientID, Endpoint: prov.Endpoint()}
	// An expired access token makes the token source refresh.
	tok, err := conf.TokenSource(ctx, &oauth2.Token{RefreshToken: f.RefreshToken}).Token()
	if err != nil {
		return "", time.Time{}, err
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return "", time.Time{}, errors.New("the refresh returned no ID token")
	}
	exp, err := idTokenExpiry(raw)
	if err != nil {
		return "", time.Time{}, err
	}
	f.IDToken, f.Expiry = raw, exp
	if tok.RefreshToken != "" {
		f.RefreshToken = tok.RefreshToken
	}
	if err := f.Save(); err != nil {
		return "", time.Time{}, err
	}
	return f.IDToken, f.Expiry, nil
}

// idTokenExpiry reads exp without checking the signature. The token came
// straight from the token endpoint over TLS, and the proxy checks it again.
func idTokenExpiry(raw string) (time.Time, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return time.Time{}, errors.New("malformed ID token")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, errors.New("malformed ID token")
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(b, &c); err != nil || c.Exp == 0 {
		return time.Time{}, errors.New("ID token has no exp")
	}
	return time.Unix(c.Exp, 0), nil
}
