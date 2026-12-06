package k3s

import (
	"context"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/juanfont/scavengers/internal/server/enrol"
)

var (
	_ enrol.NodeDeleter  = (*Nodes)(nil)
	_ enrol.TokenDeleter = (*Tokens)(nil)
)

// Nodes deletes the Nodes of retired incarnations. It implements
// enrol.NodeDeleter. The Binder deletes them again should they come back.
type Nodes struct {
	Client kubernetes.Interface
}

// DeleteNode deletes the Node called name. A Node that does not exist counts as
// deleted.
func (n *Nodes) DeleteNode(ctx context.Context, name string) error {
	err := n.Client.CoreV1().Nodes().Delete(ctx, name, metav1.DeleteOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("deleting node %s: %w", name, err)
	}
	return nil
}
