package k8sproxy

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// TokenSource gives the bearer token the proxy calls the API server with.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// saTokenSource asks for a bound token of one service account with the
// TokenRequest API and keeps it until less than half of its lifetime remains.
type saTokenSource struct {
	client    kubernetes.Interface
	namespace string
	name      string
	ttl       time.Duration
	now       func() time.Time

	mu      sync.Mutex
	token   string
	issued  time.Time
	expires time.Time
}

// NewSATokenSource returns a TokenSource for the service account. It is safe
// for concurrent use. A failed request is returned and never cached.
func NewSATokenSource(client kubernetes.Interface, namespace, name string, ttl time.Duration) TokenSource {
	return &saTokenSource{client: client, namespace: namespace, name: name, ttl: ttl, now: time.Now}
}

func (s *saTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	if s.token != "" && s.expires.Sub(now) >= s.expires.Sub(s.issued)/2 {
		return s.token, nil
	}

	secs := int64(s.ttl / time.Second)
	res, err := s.client.CoreV1().ServiceAccounts(s.namespace).CreateToken(ctx, s.name,
		&authv1.TokenRequest{Spec: authv1.TokenRequestSpec{ExpirationSeconds: &secs}}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("requesting a token for %s/%s: %w", s.namespace, s.name, err)
	}
	if res.Status.Token == "" {
		return "", errors.New("the API server returned an empty token")
	}

	expires := res.Status.ExpirationTimestamp.Time
	if expires.IsZero() {
		expires = now.Add(s.ttl)
	}
	s.token, s.issued, s.expires = res.Status.Token, now, expires
	return s.token, nil
}
