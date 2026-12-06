// Package k3s runs the k3s side of joining: bootstrap tokens for new agents, and
// the Binder that labels approved nodes and deletes retired ones.
package k3s

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Runner runs the k3s binary with args and returns what it printed on stdout.
type Runner interface {
	Run(ctx context.Context, args ...string) ([]byte, error)
}

// ExecRunner runs Binary, "k3s" when empty. A failed run's error carries stderr.
type ExecRunner struct {
	Binary string
}

func (r ExecRunner) Run(ctx context.Context, args ...string) ([]byte, error) {
	bin := r.Binary
	if bin == "" {
		bin = "k3s"
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		name := bin
		if len(args) >= 2 {
			name += " " + args[0] + " " + args[1]
		}
		return nil, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

var (
	tokenHashRE   = regexp.MustCompile(`^K10[0-9a-f]+$`)
	tokenIDRE     = regexp.MustCompile(`^[a-z0-9]{6}$`)
	tokenSecretRE = regexp.MustCompile(`^[a-z0-9]{16}$`)
)

// Tokens creates and deletes k3s bootstrap tokens through Runner. It implements
// enrol.BootstrapTokens.
type Tokens struct {
	Runner Runner
}

// Create is CreateBootstrapToken, for enrol.BootstrapTokens.
func (t *Tokens) Create(ctx context.Context, ttl time.Duration, description string) (string, string, error) {
	return t.CreateBootstrapToken(ctx, ttl, description)
}

// CreateBootstrapToken runs `k3s token create` and returns the full token,
// K10<CA hash>::<id>.<secret>, and its id. The token is the last line printed.
func (t *Tokens) CreateBootstrapToken(ctx context.Context, ttl time.Duration, description string) (token, id string, err error) {
	out, err := t.Runner.Run(ctx, "token", "create", "--ttl", ttl.String(), "--description", description)
	if err != nil {
		return "", "", fmt.Errorf("creating bootstrap token: %w", err)
	}
	token, id, err = parseToken(out)
	if err != nil {
		return "", "", fmt.Errorf("creating bootstrap token: %w", err)
	}
	return token, id, nil
}

// parseToken reads the token from the last line of out that is not blank. Its
// errors never quote the output, which may hold a secret.
func parseToken(out []byte) (token, id string, err error) {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if last == "" {
		return "", "", errors.New("k3s printed no token")
	}
	hash, rest, ok := strings.Cut(last, "::")
	if !ok || !tokenHashRE.MatchString(hash) {
		return "", "", errors.New("k3s output does not end in a K10<hash>::<id>.<secret> token")
	}
	id, secret, ok := strings.Cut(rest, ".")
	if !ok || !tokenIDRE.MatchString(id) || !tokenSecretRE.MatchString(secret) {
		return "", "", errors.New("k3s output does not end in a K10<hash>::<id>.<secret> token")
	}
	return last, id, nil
}

// DeleteBootstrapToken runs `k3s token delete id`. A token that no longer exists
// is not an error.
func (t *Tokens) DeleteBootstrapToken(ctx context.Context, id string) error {
	if !tokenIDRE.MatchString(id) {
		return fmt.Errorf("deleting bootstrap token: %q is not a token id", id)
	}
	if _, err := t.Runner.Run(ctx, "token", "delete", id); err != nil {
		// Only k3s saying this token's secret is gone means it is gone. A missing
		// binary or kubeconfig also says "not found" and must not count.
		if !errors.Is(err, exec.ErrNotFound) &&
			strings.Contains(err.Error(), `"bootstrap-token-`+id+`" not found`) {
			return nil
		}
		return fmt.Errorf("deleting bootstrap token %s: %w", id, err)
	}
	return nil
}
