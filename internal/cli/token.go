package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientauthv1 "k8s.io/client-go/pkg/apis/clientauthentication/v1"

	"github.com/juanfont/scavengers/internal/cli/session"
)

const sessionExpired = "session expired, run scav login"

// tokenCmd is the exec credential plugin kubectl runs. It never prompts and
// never opens a browser.
func tokenCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return badUsage(stderr)
	}
	f, err := session.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stderr, sessionExpired)
		} else {
			fmt.Fprintf(stderr, "scav: %v\n", err)
		}
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tok, exp, err := f.Fresh(ctx)
	if err != nil {
		fmt.Fprintln(stderr, sessionExpired)
		return 1
	}
	cred := clientauthv1.ExecCredential{
		TypeMeta: metav1.TypeMeta{Kind: "ExecCredential", APIVersion: clientauthv1.SchemeGroupVersion.String()},
		Status: &clientauthv1.ExecCredentialStatus{
			Token:               tok,
			ExpirationTimestamp: &metav1.Time{Time: exp},
		},
	}
	if err := json.NewEncoder(stdout).Encode(cred); err != nil {
		fmt.Fprintf(stderr, "scav: %v\n", err)
		return 1
	}
	return 0
}
