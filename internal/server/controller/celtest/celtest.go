// Package celtest evaluates admission rules the way the API server does, with
// the Kubernetes CEL libraries, so tests need no cluster.
package celtest

import (
	"testing"

	"github.com/google/cel-go/cel"
	"k8s.io/apiserver/pkg/cel/library"

	"github.com/juanfont/scavengers/internal/server/controller"
)

// Failing returns the ids of the rules that object does not satisfy. object
// is a Job or a Pod as the API server would hand it to a policy.
func Failing(t testing.TB, rules []controller.Rule, object map[string]any) []string {
	t.Helper()
	env, err := cel.NewEnv(
		cel.Variable("object", cel.MapType(cel.StringType, cel.DynType)),
		library.Quantity(),
	)
	if err != nil {
		t.Fatalf("cel env: %v", err)
	}
	var failed []string
	for _, r := range rules {
		ast, iss := env.Compile(r.Expression)
		if iss.Err() != nil {
			t.Fatalf("rule %s does not compile: %v", r.ID, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			t.Fatalf("rule %s program: %v", r.ID, err)
		}
		out, _, err := prg.Eval(map[string]any{"object": object})
		// An error fails the rule, as it does in the API server.
		if err != nil || out.Value() != true {
			failed = append(failed, r.ID)
		}
	}
	return failed
}
