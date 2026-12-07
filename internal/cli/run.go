package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
	"sigs.k8s.io/yaml"

	"github.com/juanfont/scavengers/internal/cli/jobspec"
	"github.com/juanfont/scavengers/internal/cli/session"
	"github.com/juanfont/scavengers/internal/joinproto"
)

// runTimeout bounds the lookups and the submit of one scav run.
const runTimeout = time.Minute

// envFlag collects repeated --env K=V.
type envFlag map[string]string

func (e envFlag) String() string { return "" }

func (e envFlag) Set(s string) error {
	k, v, ok := strings.Cut(s, "=")
	if !ok || k == "" {
		return fmt.Errorf("%q is not K=V", s)
	}
	e[k] = v
	return nil
}

// quantityFlag is a resource quantity that knows whether it was set.
type quantityFlag struct {
	q   resource.Quantity
	set bool
}

func (f *quantityFlag) String() string { return "" }

func (f *quantityFlag) Set(s string) error {
	q, err := resource.ParseQuantity(s)
	if err != nil {
		return err
	}
	f.q, f.set = q, true
	return nil
}

func runCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scav run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	team := fs.String("team", "", "team to run for, the namespace")
	class := fs.String("class", "", "GPU class to run on")
	name := fs.String("name", "", "name of the Job, default generated from the image")
	uid := fs.Int64("uid", 1000, "user id to run as")
	backoff := fs.Int("backoff", 6, "backoffLimit of the Job")
	dry := fs.Bool("dry-run", false, "print the Job and do not submit it")
	out := fs.String("o", "", "output of --dry-run, only yaml")
	env := envFlag{}
	fs.Var(env, "env", "environment variable K=V, repeatable")
	var cpu, mem, storage quantityFlag
	fs.Var(&cpu, "cpu", "CPU, default the slot of the class")
	fs.Var(&mem, "memory", "memory, default the slot of the class")
	fs.Var(&storage, "storage", "ephemeral storage")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 || *backoff < 0 {
		return badUsage(stderr)
	}
	image, rest := fs.Arg(0), fs.Args()[1:]
	var command []string
	if len(rest) > 0 {
		if rest[0] != "--" {
			return badUsage(stderr)
		}
		command = rest[1:]
	}
	if *out != "" && (!*dry || *out != "yaml") || *dry && *out != "yaml" {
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
	ctx, cancel := context.WithTimeout(context.Background(), runTimeout)
	defer cancel()
	warnIfBehindServer(ctx, f, stderr)

	if *team == "" {
		teams, err := f.Teams(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "cannot tell your teams: %v; pick one with --team\n", err)
			return 1
		}
		slices.Sort(teams)
		switch len(teams) {
		case 0:
			fmt.Fprintln(stderr, "you are in no scav team")
			return 2
		case 1:
			*team = teams[0]
		default:
			fmt.Fprintf(stderr, "you are in teams %s; pick one with --team\n", strings.Join(teams, ", "))
			return 2
		}
	}

	if !cpu.set || !mem.set {
		slot, err := slotFor(ctx, f, *class)
		if err != nil {
			var ue usageError
			fmt.Fprintf(stderr, "scav: %v\n", err)
			if errors.As(err, &ue) {
				return 2
			}
			return 1
		}
		if !cpu.set {
			cpu.q = slot.cpu
		}
		if !mem.set {
			mem.q = slot.mem
		}
	}
	if !storage.set {
		storage.q = resource.MustParse("20Gi")
	}

	job := jobspec.Build(jobspec.Options{
		Name: *name, Team: *team, Image: image, Class: *class, Command: command, Env: env,
		CPU: cpu.q, Memory: mem.q, Storage: storage.q, UID: *uid, Backoff: int32(*backoff),
	})
	body, err := json.Marshal(job)
	if err != nil {
		fmt.Fprintf(stderr, "scav: %v\n", err)
		return 1
	}

	if *dry {
		y, err := jobYAML(body)
		if err != nil {
			fmt.Fprintf(stderr, "scav: %v\n", err)
			return 1
		}
		stdout.Write(y)
		return 0
	}
	return submit(ctx, f, *team, body, stdout, stderr)
}

// usageError is a mistake in what the user asked for, as opposed to a failure.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

type slot struct{ cpu, mem resource.Quantity }

// slotFor is the CPU and memory of one GPU of class, or the smallest of every
// class when none is given, as the server reports them.
func slotFor(ctx context.Context, f *session.File, class string) (slot, error) {
	hc, err := session.HTTPClient(f.CA)
	if err != nil {
		return slot{}, err
	}
	cfg, err := fetchCLIConfig(ctx, hc, strings.TrimRight(f.Server, "/"))
	if err != nil {
		return slot{}, err
	}
	if len(cfg.Classes) == 0 {
		return slot{}, errors.New("the server lists no GPU classes")
	}
	var names []string
	for _, c := range cfg.Classes {
		names = append(names, c.Name)
		if c.Name == class {
			return parseSlot(c)
		}
	}
	if class != "" {
		slices.Sort(names)
		return slot{}, usageError{fmt.Sprintf("unknown class %s, the classes are %s", class, strings.Join(names, ", "))}
	}
	// The smallest CPU and the smallest memory of any class, which is what
	// the slot rule allows a Job that names no class.
	var out slot
	for i, c := range cfg.Classes {
		s, err := parseSlot(c)
		if err != nil {
			return slot{}, err
		}
		if i == 0 || s.cpu.Cmp(out.cpu) < 0 {
			out.cpu = s.cpu
		}
		if i == 0 || s.mem.Cmp(out.mem) < 0 {
			out.mem = s.mem
		}
	}
	return out, nil
}

func parseSlot(c joinproto.ClassSlot) (slot, error) {
	cpu, err := resource.ParseQuantity(c.CPU)
	if err != nil {
		return slot{}, fmt.Errorf("class %s cpu: %w", c.Name, err)
	}
	mem, err := resource.ParseQuantity(c.Memory)
	if err != nil {
		return slot{}, fmt.Errorf("class %s memory: %w", c.Name, err)
	}
	return slot{cpu, mem}, nil
}

// jobYAML is the Job as YAML, without the empty fields Go adds.
func jobYAML(body []byte) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	delete(m, "status")
	for _, path := range [][]string{{"metadata"}, {"spec", "template", "metadata"}} {
		cur := m
		for _, k := range path {
			next, _ := cur[k].(map[string]any)
			if next == nil {
				cur = nil
				break
			}
			cur = next
		}
		if cur != nil {
			delete(cur, "creationTimestamp")
		}
	}
	return yaml.Marshal(m)
}

func submit(ctx context.Context, f *session.File, team string, body []byte, stdout, stderr io.Writer) int {
	tok, _, err := f.Fresh(ctx)
	if err != nil {
		fmt.Fprintln(stderr, sessionExpired)
		return 1
	}
	hc, err := session.HTTPClient(f.CA)
	if err != nil {
		fmt.Fprintf(stderr, "scav: %v\n", err)
		return 1
	}
	u := strings.TrimRight(f.APIServer, "/") + "/apis/batch/v1/namespaces/" + url.PathEscape(team) + "/jobs"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(stderr, "scav: %v\n", err)
		return 1
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "scav: cannot reach the API server: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	var r struct {
		Kind     string `json:"kind"`
		Message  string `json:"message"`
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
	}
	_ = json.Unmarshal(b, &r)
	if resp.StatusCode/100 != 2 {
		if r.Kind == "Status" && r.Message != "" {
			fmt.Fprintln(stderr, r.Message)
		} else {
			fmt.Fprintf(stderr, "scav: the API server returned %s\n", resp.Status)
		}
		return 1
	}
	if r.Metadata.Name == "" {
		fmt.Fprintln(stderr, "scav: the API server's answer has no Job name")
		return 1
	}
	fmt.Fprintf(stdout, "job %s/%s submitted\n", r.Metadata.Namespace, r.Metadata.Name)
	return 0
}
