// Package session holds the login the scav CLI keeps between commands, and
// refreshes it. scav token and scav run both use it.
package session

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// refreshWindow is how close to expiry an ID token is refreshed.
const refreshWindow = 60 * time.Second

// File is the session on disk.
type File struct {
	Server string `json:"server"`
	// APIServer is the URL of the API proxy, for Teams.
	APIServer string `json:"api_server"`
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

// lock takes an exclusive lock beside the session file. kubectl starts one
// scav token per call, and with rotating refresh tokens two refreshes at once
// make one fail, or revoke the whole family.
func lock() (unlock func(), err error) {
	p, err := Path()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	l, err := os.OpenFile(p+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(l.Fd()), syscall.LOCK_EX); err != nil {
		l.Close()
		return nil, err
	}
	return func() { l.Close() }, nil
}

// Save writes the session 0600 through a temp file and a rename.
func (f *File) Save() error {
	unlock, err := lock()
	if err != nil {
		return err
	}
	defer unlock()
	return f.save()
}

func (f *File) save() error {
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
	return WriteFileAtomic(p, b)
}

// WriteFileAtomic replaces path through a 0600 temp file in the same
// directory, synced before the rename and the directory after, so a crash
// leaves the old file whole.
func WriteFileAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".scav-*")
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
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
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
// remain. The new tokens are saved. It never prompts. The refresh runs under
// a lock, and if another process refreshed meanwhile its tokens are used.
func (f *File) Fresh(ctx context.Context) (string, time.Time, error) {
	if f.fresh() {
		return f.IDToken, f.Expiry, nil
	}
	unlock, err := lock()
	if err != nil {
		return "", time.Time{}, err
	}
	defer unlock()
	cur, err := Load()
	if err != nil {
		return "", time.Time{}, err
	}
	*f = *cur
	if f.fresh() {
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
	// A token with no expiry is never refreshed, so mark it expired.
	tok, err := conf.TokenSource(ctx, &oauth2.Token{RefreshToken: f.RefreshToken, Expiry: time.Now().Add(-time.Hour)}).Token()
	if err != nil {
		return "", time.Time{}, err
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return "", time.Time{}, errors.New("the refresh returned no ID token")
	}
	idt, err := prov.Verifier(&oidc.Config{ClientID: f.ClientID}).Verify(ctx, raw)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("refreshed ID token: %w", err)
	}
	f.IDToken, f.Expiry = raw, idt.Expiry
	if tok.RefreshToken != "" {
		f.RefreshToken = tok.RefreshToken
	}
	if err := f.save(); err != nil {
		return "", time.Time{}, err
	}
	return f.IDToken, f.Expiry, nil
}

func (f *File) fresh() bool { return time.Until(f.Expiry) >= refreshWindow }

// teamPrefix is the group prefix the proxy gives a user's teams.
const teamPrefix = "scav:"

// Teams asks the API proxy who it thinks the user is and returns the teams,
// the groups it impersonates, without their prefix.
func (f *File) Teams(ctx context.Context) ([]string, error) {
	tok, _, err := f.Fresh(ctx)
	if err != nil {
		return nil, err
	}
	hc, err := HTTPClient(f.CA)
	if err != nil {
		return nil, err
	}
	body := `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`
	u := strings.TrimRight(f.APIServer, "/") + "/apis/authentication.k8s.io/v1/selfsubjectreviews"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader([]byte(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("the API proxy returned %s", resp.Status)
	}
	var r struct {
		Status struct {
			UserInfo struct {
				Groups []string `json:"groups"`
			} `json:"userInfo"`
		} `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil {
		return nil, fmt.Errorf("the API proxy's answer: %w", err)
	}
	var teams []string
	for _, g := range r.Status.UserInfo.Groups {
		if t, ok := strings.CutPrefix(g, teamPrefix); ok && t != "" {
			teams = append(teams, t)
		}
	}
	return teams, nil
}
