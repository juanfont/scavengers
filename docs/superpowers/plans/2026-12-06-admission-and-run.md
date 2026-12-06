# Admission and scav run Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Users log in with OIDC, reach the Kubernetes API only through `scav-server`, and submit Jobs that the cluster checks against Scav's rules. Retired nodes are refused by the API server.

**Architecture:** `scav-server` gains three pieces. An impersonating proxy on `/k8s/` maps a verified ID token to `oidc:<email>` and `scav:<team>` groups. A loopback authorization webhook refuses retired node identities and limits what the proxy may impersonate. The controller applies RBAC, admission policies, a RuntimeClass and NetworkPolicies next to the Kueue objects it already owns. The `scav` CLI gains `login`, `token` and `run`. The agent adds a firewall rule that keeps pods off tailnets.

**Tech Stack:** Go, k3s v1.37.3+k3s1 (structured authorization config, ValidatingAdmissionPolicy and MutatingAdmissionPolicy v1), Kueue v0.21.0, coreos/go-oidc v3, golang.org/x/oauth2, cel-go for unit tests of the policy expressions, client-go `clientcmd` in the CLI.

**Spec:** Design doc "Project Scavengers", sections "Admission" (rules table), "Identity and login", trust model "Retired machines". Findings: `spike/admission/FINDINGS.md`.

## Global Constraints

- Impersonated identities: user `oidc:<email>`, groups `scav:<team>`. The proxy never forwards a client's own `Authorization` or any `Impersonate-*` header.
- The proxy's service account is `kube-system/scav-proxy`. Its ClusterRole may impersonate `users` (any name) and `groups` with `resourceNames` set to exactly the configured `scav:<team>` groups.
- Authorization config, in this order: webhook `scav-nodes` (match `'system:nodes' in request.groups`, `failurePolicy: NoOpinion`, `authorizedTTL: 30s`, `unauthorizedTTL: 5s`), webhook `scav-proxy` (match `request.user == 'system:serviceaccount:kube-system:scav-proxy'`, `failurePolicy: Deny`, same TTLs), `Node`, `RBAC`. `timeout: 3s`, `subjectAccessReviewVersion: v1`, `matchConditionSubjectAccessReviewVersion: v1`.
- The webhook listens on loopback only, plain HTTP, default `127.0.0.1:7445`, path `/authorize`.
- Node rule: a user `system:node:<name>` whose name matches `^scav-[a-z2-7]{8}-[0-9]+$` (the incarnation node name format) is denied unless its incarnation is `pending` or `active`. A store error denies. Other names get no opinion, so a server host called `scav-it-srv` is never looked up.
- Proxy rule: `impersonate` on `users` is allowed only for names starting `oidc:`, on `groups` only for names starting `scav:`, anything else under `impersonate` (uids, userextras, other resources) is denied. Every other request from the proxy's identity gets no opinion.
- Denial reasons: `scav: node <name> is retired`, `scav: node <name> is unknown`, `scav: node lookup failed`, `scav: the proxy may only impersonate oidc: users and scav: groups`.
- Admission rules (design table) apply to `batch/v1` Jobs on CREATE and UPDATE in namespaces labelled `scav.dev/tenant: "true"`, only when `!request.userInfo.username.startsWith('system:')`. Each rule's message starts `scav rule <id>: `. Rule ids: `one-pod`, `one-gpu`, `slot`, `limits-equal-requests`, `ephemeral-storage`, `restart-never`, `backoff`, `grace`, `reclaim-policy`, `no-node-name`, `no-scheduler`, `no-scav-tolerations`, `no-runtime-class`, `no-privilege`, `no-host`, `restricted`.
- Bare Pods: CREATE of `pods` in tenant namespaces by a user not starting `system:` is refused with `scav rule no-bare-pods: submit a Job, not a Pod`.
- MutatingAdmissionPolicy `scav-pin-runtime` sets `runtimeClassName: scav` on every pod created in a tenant namespace. RuntimeClass `scav` has handler `k3s.runtime_handler`, default `nvidia`.
- Tenant namespaces carry `pod-security.kubernetes.io/enforce: restricted`.
- `backoffLimit` at least 6, `terminationGracePeriodSeconds` at most 30, `restartPolicy: Never`, `parallelism` and `completions` unset or 1, exactly one container, `nvidia.com/gpu` limit exactly `1`.
- The CLI is a public OIDC client: authorization code with PKCE and a `127.0.0.1` redirect, `--device` for the device flow. Tokens live in a `0600` file at `$XDG_CONFIG_HOME/scav/token.json` (default `~/.config/scav/token.json`).
- `scav token` prints an `ExecCredential` (`client.authentication.k8s.io/v1`) with the ID token and its expiry. On a refresh failure it exits 1 with `session expired, run scav login`.
- Tokens, refresh tokens and the proxy's service account token never appear in logs.
- Pinned stack as in AGENTS.md. Writing rules from AGENTS.md apply to all prose, comments, commit messages and CLI output.

## Review Focus

1. **A token minted for the portal's client, an expired token, or one from another issuer** must get 401 from the proxy, never a request as someone. Task 5 tests each.
2. **A user in no team** gets 403 `not in any scav team` from the proxy, not an anonymous request. A user in two teams gets both groups, and `scav run` asks for `--team`. Tasks 5 and 8.
3. **The server's own node and every identity outside the incarnation name format** keep working when the store is down or the webhook is down. Only incarnation-named nodes fail closed on a store error. Task 2.
4. **Streaming through the proxy** (`exec -it`, `logs -f`, `port-forward`, `get -w`) after the proxy's service account token has been renewed. Tasks 5 and 10.
5. **Kueue's own updates to a Job** (unsuspend, nodeSelector injection) must pass the policies, and a Job that kubectl submits without a queue label still lands in `default`. Task 10.

## Decisions to check

- CLI tokens use the IdP directly, as the design says. A second OIDC client (public, no secret) is registered for the CLI and named in `oidc.cli_client_id`. The proxy accepts only ID tokens whose audience is that client.
- The OS keyring is left for later. Tokens go to the `0600` file on every platform in v0.1.
- Slots: a new config map `slots` gives CPU and memory per class. A Job that pins a class with `nodeSelector` on `node-restriction.kubernetes.io/scav-gpu-class` is checked against that class's slot, one that doesn't against the smallest slot.
- The agent's firewall keeps pods off tailnet ranges and the host's own addresses except DNS on the bridge gateway. LAN and other egress are left to NetworkPolicy.

---

### Task 1: Config for login, slots, webhook and tenants

**Files:**
- Modify: `internal/server/types/config.go`, `config.example.yml`
- Test: `internal/server/types/config_test.go`

**Interfaces:**
- Produces: `OIDCConfig.CLIClientID string` (`oidc.cli_client_id`, required), `OIDCConfig.GroupsClaim string` (`oidc.groups_claim`, default `groups`), `type Slot struct { CPU, Memory resource.Quantity }`, `Config.Slots map[string]Slot` (`slots`, keys are class names), `K3sConfig.AuthzListen string` (`k3s.authz_listen`, default `127.0.0.1:7445`), `K3sConfig.RuntimeHandler string` (`k3s.runtime_handler`, default `nvidia`), `type TenantConfig struct { EgressCIDRs []netip.Prefix }`, `Config.Tenant TenantConfig` (`tenant.egress_cidrs`).
- Produces: `func (c *Config) SmallestSlot() Slot` (smallest CPU, smallest memory, taken separately).

- [ ] **Step 1: Write the failing tests**

`TestSlotsRequiredForEveryClass`: classes `[a, b]` with slots only for `a` fails with `slots.b is required`. `TestSlotParse`: `{cpu: "8", memory: "32Gi"}` gives `resource.MustParse("8")` and `resource.MustParse("32Gi")`. `TestSlotNotPositive`: cpu `0` fails with `slots.a.cpu must be positive`. `TestCLIClientIDRequired`: missing gives `oidc.cli_client_id is required`. `TestAuthzListenLoopback`: `0.0.0.0:7445` fails with `k3s.authz_listen must be a loopback address`. `TestEgressCIDRs`: `["10.0.0.0/24"]` parses, `"nope"` fails naming the entry. `TestSmallestSlot`: `a{8,32Gi}`, `b{16,16Gi}` gives `{8,16Gi}`. Defaults: groups claim `groups`, runtime handler `nvidia`.

- [ ] **Step 2: Run, expect FAIL**

`go test ./internal/server/types/ -run 'Slot|CLIClient|AuthzListen|Egress|Smallest'`

- [ ] **Step 3: Implement** in `config.go` beside the existing fields and validation. Add the new keys to `config.example.yml` with one comment line each.

- [ ] **Step 4: Run, expect PASS**, then `go test ./internal/server/...`.

- [ ] **Step 5: Commit** `server: config for CLI login, slots, the authorization webhook and tenant egress`

---

### Task 2: Authorization webhook

**Files:**
- Create: `internal/server/authz/authz.go`, `internal/server/authz/authz_test.go`, `internal/server/authz/k3sconfig.go`
- Modify: `internal/server/app.go` (serve it), `cmd/scav-server/cli/root.go`, create `cmd/scav-server/cli/authzconfig.go`
- Test: `internal/server/authz/authz_test.go`, `cmd/scav-server/cli/authzconfig_test.go`

**Interfaces:**
- Consumes: `enrol.Store.IncarnationByNode(ctx, name) (enrol.Incarnation, error)`, `enrol.ErrNotFound`, states `enrol.StatePending|StateActive|StateRetired`.
- Produces: `type NodeLookup interface { IncarnationByNode(ctx context.Context, name string) (enrol.Incarnation, error) }`, `func Handler(nodes NodeLookup, log zerolog.Logger) http.Handler` (serves `POST /authorize`), `const ProxyUser = "system:serviceaccount:kube-system:scav-proxy"`, `func K3sFiles(listen string) (authzYAML, kubeconfigYAML []byte)`.
- Produces: `scav-server k3s authz-config --dir <dir>` writes `<dir>/authz.yaml` and `<dir>/authz-kubeconfig.yaml`, mode `0644`, and prints the k3s flag `--kube-apiserver-arg=authorization-config=<dir>/authz.yaml`.

- [ ] **Step 1: Write the failing tests**

Table test over `SubjectAccessReview` v1 JSON bodies against a fake `NodeLookup`:
- `system:node:scav-m1-1`, incarnation active → `allowed:false, denied:false`.
- same, pending → no opinion.
- same, retired → `denied:true`, reason `scav: node scav-m1-1 is retired`.
- same, `ErrNotFound` → denied, `scav: node scav-m1-1 is unknown`.
- same, other error → denied, `scav: node lookup failed`.
- `system:node:srv1` and `system:node:scav-it-srv` → no opinion, lookup never called.
- `ProxyUser`, `impersonate users oidc:a@x` → no opinion. `impersonate users system:kube-controller-manager` → denied. `impersonate groups scav:team-a` → no opinion. `impersonate groups system:masters` → denied. `impersonate uids x` → denied. `impersonate userextras/scopes` → denied. `ProxyUser` with verb `get pods` → no opinion.
- Response echoes `apiVersion`, `kind` and has `Content-Type: application/json`. A body that isn't JSON gets 400.

`TestK3sFiles`: parse `authzYAML` into `apiserver.config.k8s.io/v1 AuthorizationConfiguration` as a map and assert authorizer order `scav-nodes, scav-proxy, Node, RBAC`, both failure policies, TTLs, timeout and match expressions exactly as in Global Constraints; the kubeconfig's server is `http://127.0.0.1:7445/authorize`.

`TestAuthzConfigCommand`: writes both files under a temp dir, prints the flag line.

- [ ] **Step 2: Run, expect FAIL**

- [ ] **Step 3: Implement.** Decode only the fields used. Serve on `cfg.K3s.AuthzListen` from `app.go` next to the other listeners, with `ReadHeaderTimeout: 5s`; it shuts down with the app. Log each denial at info with the user and reason.

- [ ] **Step 4: Run, expect PASS**

- [ ] **Step 5: Commit** `server: authorization webhook for retired nodes and the proxy's impersonation`

---

### Task 3: Cluster objects for tenants and the proxy

**Files:**
- Create: `internal/server/controller/tenancy.go`, `internal/server/controller/tenancy_test.go`
- Modify: `internal/server/controller/kueue.go` (`Desired`, `ApplyKueue`), `internal/server/controller/controller.go` (`applyKueue` builds them too)

**Interfaces:**
- Consumes: `Desired`, `apply`, `meta`, `withLabels`, field manager `scav-controller`, label `app.kubernetes.io/managed-by=scav-controller`.
- Produces: `Desired` gains `Cluster []*unstructured.Unstructured` (cluster-scoped, applied first) and `Namespaced []*unstructured.Unstructured` (applied after namespaces). `func TenancyObjects(teams []types.Team, runtimeHandler string, egress []netip.Prefix) (cluster, namespaced []*unstructured.Unstructured)`. Admission policies come in Task 4 and are appended to `cluster`.

Objects:
- ClusterRole `scav-tenant`: `batch/jobs` all verbs; `pods` get, list, watch, delete; `pods/log` get; `pods/exec` create, get; `pods/portforward` create, get; `events` get, list, watch; `configmaps` and `secrets` all verbs; `kueue.x-k8s.io` `workloads` and `localqueues` get, list, watch.
- Per team, RoleBinding `scav-tenant` in namespace `<team>` binding group `scav:<team>` to `scav-tenant`.
- ServiceAccount `kube-system/scav-proxy`. ClusterRole `scav-impersonate`: `users` impersonate; `groups` impersonate with `resourceNames` the sorted `scav:<team>` list. ClusterRoleBinding `scav-proxy-impersonate`.
- RuntimeClass `scav`, handler from config.
- Team namespaces gain label `pod-security.kubernetes.io/enforce: restricted` (in `KueueObjects`).
- Per team, NetworkPolicy `scav-default-deny` (all pods, both directions) and `scav-egress`: egress UDP and TCP 53 to any, and to each `egress` CIDR.

- [ ] **Step 1: Write the failing tests**

`TestTenancyObjects` asserts each object above by name, kind and the exact rules and subjects. `TestImpersonateGroupsSorted`: teams `b, a` give `resourceNames: [scav:a, scav:b]`. `TestNamespacesRestricted`: `KueueObjects` namespaces carry the PSA label. `TestApplyOrder`: with a fake dynamic client, cluster objects are applied before namespaces and namespaced objects after.

- [ ] **Step 2: Run, expect FAIL**

- [ ] **Step 3: Implement.** A removed team's RoleBinding and NetworkPolicies are left in place, like its namespace. Its group drops out of `scav-impersonate`, so the proxy can no longer act for it.

- [ ] **Step 4: Run, expect PASS**

- [ ] **Step 5: Commit** `server: RBAC, the proxy's service account, RuntimeClass and network policy for tenants`

---

### Task 4: Admission policies

**Files:**
- Create: `internal/server/controller/policies.go`, `internal/server/controller/policies_test.go`
- Modify: `internal/server/controller/controller.go` (append to cluster objects), `go.mod` (`github.com/google/cel-go` as a direct test dependency if not already present)

**Interfaces:**
- Consumes: `types.Slot`, `Config.Slots`, `Config.SmallestSlot()`.
- Produces: `func PolicyObjects(slots map[string]types.Slot) []*unstructured.Unstructured` returning ValidatingAdmissionPolicy `scav-job-rules` and binding, ValidatingAdmissionPolicy `scav-no-bare-pods` and binding, MutatingAdmissionPolicy `scav-pin-runtime` and binding. `scav-pin-runtime` also sets `dnsPolicy: Default` on every tenant pod, so pods use the node resolver the agent serves (Task 9b). `func JobRules(slots map[string]types.Slot) []Rule` with `type Rule struct { ID, Expression, Message string }`. `package celtest` at `internal/server/controller/celtest` with `func Failing(t testing.TB, rules []controller.Rule, object map[string]any) []string` returning the ids of rules that fail, used here and by Task 8.
- Create also: `internal/server/controller/celtest/celtest.go`.

`scav-job-rules` uses `failurePolicy: Fail`, `matchConstraints` on tenant namespaces and jobs, `matchConditions: [{name: users-only, expression: "!request.userInfo.username.startsWith('system:')"}]`, `validationActions: [Deny]`, and one validation per rule in Global Constraints order. Slot values are written into the expression as quantity strings and compared with `quantity(...)`. The `restricted` rule requires on the container: `securityContext.runAsNonRoot == true` (container or pod), `allowPrivilegeEscalation == false`, `capabilities.drop` contains `ALL`, `seccompProfile.type` `RuntimeDefault` (container or pod).

- [ ] **Step 1: Write the failing tests**

Evaluate every `JobRules` expression with cel-go, `object` declared as `map(string, dyn)`, enabling the Kubernetes `quantity` library from `k8s.io/apiserver/pkg/cel/library` if it compiles cleanly in this module, otherwise only the non-slot rules and the slot rule left to Task 10. Fixtures: `goodJob()` (what `scav run` makes, see Task 8) passes all. One mutation per rule fails exactly that rule:
`parallelism: 2` → `one-pod`; two containers → `one-pod`; gpu limit `2` → `one-gpu`; cpu `9` on class `a{8,32Gi}` pinned → `slot`; unpinned cpu `12` with slots `a{8}, b{16}` → `slot`; request `1` limit `2` → `limits-equal-requests`; no ephemeral-storage limit → `ephemeral-storage`; `restartPolicy: OnFailure` → `restart-never`; `backoffLimit: 5` → `backoff`; grace `31` → `grace`; no podFailurePolicy → `reclaim-policy`; `nodeName` → `no-node-name`; `schedulerName: x` → `no-scheduler`; toleration key `scav.dev/held` → `no-scav-tolerations`; toleration `operator: Exists` with no key → `no-scav-tolerations`; `runtimeClassName` → `no-runtime-class`; `privileged: true` → `no-privilege`; `hostNetwork` or a `hostPath` volume → `no-host`; missing `drop: [ALL]` → `restricted`.
`TestPolicyObjects` asserts names, failure policies, the match condition and the binding actions. Each message starts with `scav rule <id>: `.

- [ ] **Step 2: Run, expect FAIL**

- [ ] **Step 3: Implement.** Expressions guard every optional field with `has()`.

- [ ] **Step 4: Run, expect PASS**

- [ ] **Step 5: Commit** `server: admission policies for tenant Jobs, bare Pods and the runtime class`

---

### Task 5: The API proxy

**Files:**
- Create: `internal/server/k8sproxy/proxy.go`, `internal/server/k8sproxy/token.go`, `internal/server/k8sproxy/proxy_test.go`
- Modify: `internal/server/app.go`, `internal/server/api/app.go` (mount before the SPA fallback, outside session and CSRF middleware)

**Interfaces:**
- Consumes: `types.Team{Name, Group}`, `OIDCConfig.CLIClientID`, `OIDCConfig.GroupsClaim`, the server's admin kubeconfig (`k3s.kubeconfig`) and `k3s.api_upstream`.
- Produces: `type Identity struct { Email string; Groups []string }`, `type Verifier interface { Verify(ctx context.Context, raw string) (Identity, error) }`, `func NewOIDCVerifier(ctx context.Context, issuer, clientID, groupsClaim string) (Verifier, error)`, `type TokenSource interface { Token(ctx context.Context) (string, error) }`, `func NewSATokenSource(client kubernetes.Interface, namespace, name string, ttl time.Duration) TokenSource` (TokenRequest, renewed when less than half the TTL remains, TTL 1h), `func New(upstream *url.URL, rt http.RoundTripper, v Verifier, ts TokenSource, teams func() []types.Team, log zerolog.Logger) http.Handler` mounted at `/k8s/`.

Behaviour: no bearer or a failed verify → 401 `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Unauthorized","code":401}`. An identity with no email, or `email_verified` false → 401. Groups → teams by `Team.Group`; none → 403 Status with message `not in any scav team`. Strip `Authorization` and every header starting `Impersonate-` (case-insensitive). Set `Authorization: Bearer <sa token>`, `Impersonate-User: oidc:<email>`, one `Impersonate-Group: scav:<team>` per team. Strip `/k8s` from the path. `FlushInterval: -1`. Upgrades pass through. Log method, path, user and status at debug, never tokens.

- [ ] **Step 1: Write the failing tests**

Against an `httptest` upstream that records headers and a fake verifier:
- no token, garbage, expired (fake returns error) → 401 Status body, upstream never called.
- `alice` in team-a → upstream sees `Impersonate-User: oidc:alice@x`, `Impersonate-Group: scav:team-a`, SA bearer, path `/api/v1/namespaces/team-a/pods`.
- client sends `Impersonate-Group: system:masters` and `impersonate-user: root` → stripped.
- user in team-a and team-b → two groups. No team → 403 with the message.
- WebSocket upgrade round-trips through an upstream that echoes after `101`.
- `logs -f` style chunked response reaches the client chunk by chunk.
`TestOIDCVerifier` with a local test issuer (in-process JWKS signing RS256): right audience passes; audience of the portal client fails; expired fails; other issuer fails; groups read from the configured claim name.
`TestSATokenSource` with a fake clientset: second call within half TTL reuses, after it requests again; request error is returned, not cached.

- [ ] **Step 2: Run, expect FAIL**

- [ ] **Step 3: Implement.** Teams come from a function so config reloads in tests are possible; in the app it returns `cfg.Teams`.

- [ ] **Step 4: Run, expect PASS**

- [ ] **Step 5: Commit** `server: proxy the Kubernetes API with impersonation`

---

### Task 6: CLI config endpoint

**Files:**
- Modify: `internal/server/api/app.go`, create `internal/server/api/cliconfig.go`, `internal/server/api/cliconfig_test.go`

**Interfaces:**
- Produces: `GET /api/cli/config`, no auth, JSON `joinproto.CLIConfig{Issuer, ClientID, APIServer string; Classes []joinproto.ClassSlot; Teams []string}` with `ClassSlot{Name, CPU, Memory string}`, defined in `internal/joinproto/cli.go`. `APIServer` is `<advertise_url>/k8s`.

- [ ] **Step 1: Write the failing test** for the exact JSON from a config with two classes and two teams. Classes sorted by name.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run, expect PASS**
- [ ] **Step 5: Commit** `server: publish what the CLI needs to log in and run`

---

### Task 7: scav login and scav token

**Files:**
- Create: `internal/cli/login.go`, `internal/cli/token.go`, `internal/cli/session/session.go`, tests beside each
- Modify: `internal/cli/cli.go` (commands and usage)

**Interfaces:**
- Consumes: `GET /api/cli/config`.
- Produces: `scav login --server <url> [--device] [--ca <file>] [--kubeconfig <file>]`, `scav token`. `session.File` JSON `{server, ca, issuer, client_id, id_token, refresh_token, expiry}` at the path in Global Constraints, written `0600` by temp file and rename. `func session.Load() (*File, error)`, `func (f *File) Fresh(ctx context.Context) (idToken string, expiry time.Time, err error)` refreshing when less than 60 s remain and saving the new tokens.

`scav login`: fetch CLI config (trusting `--ca` if given), run auth code with PKCE (`S256`) on `127.0.0.1:<random port>/callback`, print the URL and try to open a browser, or with `--device` print the verification URL and user code and poll. Scopes `openid email profile offline_access` plus the groups claim if it isn't one of those. Save the session. Write a kubeconfig context `scav` (cluster `scav` at `APIServer`, CA from `--ca` embedded, user `scav` with exec `scav token`, `apiVersion: client.authentication.k8s.io/v1`, `interactiveMode: Never`) into `--kubeconfig`, default `$KUBECONFIG` first entry or `~/.kube/config`, merged with `clientcmd`, and set it current. Print `logged in as <email>, teams <a, b>` using the groups in the ID token mapped through the config's teams, or `logged in as <email>, in no team`.

- [ ] **Step 1: Write the failing tests** with an in-process fake IdP (discovery, JWKS, `/token` for code and refresh grants, device endpoints):
`TestLoginDevice` writes the session file `0600` and a kubeconfig whose exec user is exactly as above; existing contexts in the kubeconfig survive. `TestLoginPKCE` drives the loopback redirect from the test and checks `code_verifier` reached `/token`. `TestTokenFresh` prints an `ExecCredential` with the stored ID token and RFC 3339 expiry. `TestTokenRefresh` with 30 s left calls refresh once and saves the new tokens. `TestTokenRefreshFails` exits 1 with `session expired, run scav login`. `TestSessionPerms` refuses a session file readable by others with `token file <path> must be 0600`.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement** with `golang.org/x/oauth2` (`DeviceAuth`, `PKCE`) and go-oidc for discovery.
- [ ] **Step 4: Run, expect PASS**
- [ ] **Step 5: Commit** `cli: scav login and scav token`

---

### Task 8: scav run

**Files:**
- Create: `internal/cli/run.go`, `internal/cli/jobspec/jobspec.go`, tests beside each
- Modify: `internal/cli/cli.go`

**Interfaces:**
- Consumes: `session.Load`, `File.Fresh`, `GET /api/cli/config`.
- Produces: `func jobspec.Build(o jobspec.Options) *batchv1.Job` with `Options{Name, Team, Image, Class string; Command []string; Env map[string]string; CPU, Memory, Storage resource.Quantity; UID int64; Backoff int32}`. `scav run [--team t] [--class c] [--cpu q] [--memory q] [--storage q] [--uid n] [--name n] [--env K=V]... [--backoff n] [--dry-run -o yaml] <image> -- <command...>`.

Defaults: team is the user's only team, else exit 2 with `you are in teams a, b; pick one with --team`. CPU and memory default to the class's slot, or the smallest slot when no class is given. Storage default `20Gi`. UID `1000`. Backoff `6`. Name defaults to `generateName: <image base name>-`. The Job: one container `job`, requests equal limits for cpu, memory, ephemeral-storage, limit `nvidia.com/gpu: 1`, `restartPolicy: Never`, `terminationGracePeriodSeconds: 30`, `backoffLimit`, `podFailurePolicy` with an `Ignore` rule on `scav.dev/Reclaimed`, pod `securityContext` `runAsNonRoot: true`, `runAsUser: <uid>`, `seccompProfile: RuntimeDefault`, container `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, nodeSelector on the class label when `--class` is given. Submit with `POST <APIServer>/apis/batch/v1/namespaces/<team>/jobs` and the fresh ID token, trusting the session's CA. Print `job <namespace>/<name> submitted`. A Status error from the API prints its message verbatim and exits 1.

- [ ] **Step 1: Write the failing tests**
`TestBuildPassesPolicies`: `Build` output, converted to unstructured, passes every `controller.JobRules` expression (reuse the cel helper from Task 4 through an exported test helper in `internal/server/controller/celtest`). `TestBuildDefaults` asserts the fields above. `TestRunTwoTeams` exits 2 with the message. `TestRunDryRun` prints YAML and makes no request. `TestRunSubmits` against an `httptest` server checks method, path, bearer and body. `TestRunPolicyError` prints `scav rule backoff: ...` from a 422 Status.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run, expect PASS**
- [ ] **Step 5: Commit** `cli: scav run`

---

### Task 9: Agent firewall for tenant pods

**Files:**
- Create: `internal/agent/podfw/podfw.go`, `internal/agent/podfw/podfw_test.go`
- Modify: `internal/agent/daemon/joined.go` (install after the bridge exists, before the gate first opens), `internal/agent/join/leave.go` (remove it)

**Interfaces:**
- Consumes: the `Iptables` runner pattern in `internal/agent/dnat` (same binary, `-w 5`).
- Produces: `type Runner interface { Run(ctx context.Context, v6 bool, args ...string) error }`, `func Install(ctx context.Context, r Runner, podCIDR netip.Prefix, gateway netip.Addr) error`, `func Remove(ctx context.Context, r Runner) error`.

Chain `SCAV-PODS` in the `filter` table, for iptables and ip6tables, jumped to first from `INPUT` and `FORWARD` for packets with source in `podCIDR` (v4) and from the pod range's v6 if one exists (none today, so v6 gets only the tailnet drop with no source match restricted to the bridge interface `cni0`). Rules in order: accept UDP and TCP 53 to `gateway` on `INPUT`; drop to `100.64.0.0/10` (v4) and `fd7a:115c:a1e0::/48` (v6); drop everything else on `INPUT`. Install flushes and refills the chain and makes sure each jump exists exactly once; it's idempotent. A failed install keeps the machine held: the daemon sets hold `podfw` (new `state.Reason`), cleared on a later success.

- [ ] **Step 1: Write the failing tests** for the exact argument lists sent to a fake `Runner` from `10.40.3.0/24` and `10.40.3.1`, a second install producing no duplicate jumps, and for the daemon: a failing installer leaves hold `podfw` and the gate shut.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement**
- [ ] **Step 4: Run, expect PASS**
- [ ] **Step 5: Commit** `agent: keep tenant pods off tailnets and the host`

---

### Task 9b: DNS for island pods

Island pods can't reach CoreDNS on the server, and the host's own resolver may be anywhere (or `127.0.0.53` with systemd-resolved). The agent serves DNS on the bridge gateway and kubelet hands that to pods.

**Files:**
- Create: `internal/agent/podns/podns.go`, `internal/agent/podns/podns_test.go`
- Modify: `internal/agent/daemon/joined.go` (start it once `cni0` has the gateway address, before the gate first opens), `internal/agent/join/join.go` or wherever the k3s agent flags are written (add `--resolv-conf=/run/scav/resolv.conf`), the matching leave cleanup.

**Interfaces:**
- Produces: `func Upstreams(paths ...string) ([]netip.AddrPort, error)` reading the first file that exists of `/run/systemd/resolve/resolv.conf`, `/etc/resolv.conf`, keeping loopback servers only when they are the host's (`127.0.0.53` is fine, the agent runs on the host), port 53. `func Serve(ctx context.Context, listen netip.Addr, upstreams []netip.AddrPort, log zerolog.Logger) error` forwarding UDP and TCP on `listen:53` to the upstreams in order, 2 s per try. `func WriteResolvConf(path string, gateway netip.Addr) error` writing `nameserver <gateway>` with mode 0644 by temp file and rename.

A forwarder that fails to start keeps the machine held with hold `podns`, cleared on a later success, like `podfw`.

- [ ] **Step 1: Write the failing tests:** `Upstreams` from fixture files (systemd one preferred, comments and `search` ignored, IPv6 servers kept); `Serve` against an in-process upstream answers an A query over UDP and over TCP and falls through to the second upstream when the first times out; `WriteResolvConf` content and mode; the daemon sets hold `podns` when `Serve` can't bind.
- [ ] **Step 2: Run, expect FAIL**
- [ ] **Step 3: Implement** with plain sockets (copy the query, relay the answer, keep the ID). No new dependency.
- [ ] **Step 4: Run, expect PASS**, plus the agent integration suite (7 pass).
- [ ] **Step 5: Commit** `agent: serve DNS to island pods on the bridge gateway`

---

### Task 10: End-to-end admission suite

**Files:**
- Create: `test/integration/fakeidp/main.go` (static binary for the harness), `test/integration/admission_test.go`
- Modify: `test/integration/harness.go` (k3s server gets the authorization config written by `scav-server k3s authz-config`; server config gets the fake IdP, `cli_client_id`, `slots`, `k3s.runtime_handler: runc`), `.github/workflows/integration.yml` (new `admission` job), `test/integration/README.md`

The fake IdP auto-approves every device code for a user chosen by the test (`/admin/next?email=..&groups=..`), signs RS256 ID tokens with a 2 minute lifetime, supports refresh, and serves discovery and JWKS.

Tests (name, pass condition):
1. `TestLoginAndKubectl`: `scav login --device` in a client container, then `kubectl get pods -n team-a` works; `-n team-b` and `get nodes` are Forbidden naming `oidc:alice@example.org`; `--as-group=system:masters` still runs as alice.
2. `TestScavRunOnBorrowedGPU`: `scav run busybox:1.37 -- sh -c 'echo done'` completes on the agent; its pod has `runtimeClassName: scav`; `kubectl logs -f` and `kubectl exec` through the proxy work after waiting past one ID token refresh.
3. `TestRulesRejectOnApply`: a hand-written Job missing the reclaim policy and one with `runtimeClassName` are rejected by `kubectl apply` with the rule id in the error; a bare Pod is refused with `no-bare-pods`; a Job without a queue label, otherwise valid, is admitted through `default` and completes (Kueue's own updates pass).
4. `TestRetiredNodeRefused`: copy the agent's kubelet kubeconfig out before retirement; after `scav-server machine retire`, a request with it from the server host (no network fence involved) is refused within 10 s with `scav: node <name> is retired`.
5. `TestProxyCannotImpersonateSystem`: a token for `scav-proxy` impersonating `system:kube-controller-manager` is refused; impersonating `oidc:x` with `scav:team-a` works.
6. `TestWebhookDownFailsSafe`: stop scav-server; the agent node stays Ready for 60 s and `kubectl` with the admin kubeconfig works; the proxy SA can do nothing.
7. `TestPodsOffTailnet`: from a tenant pod, the donor tailnet peer is unreachable, a name resolves through the gateway forwarder, and a DNS query sent straight to an outside address times out.

- [ ] **Step 1: Write the tests and harness changes.** Run `go test -tags integration ./test/integration/ -run 'TestLoginAndKubectl|TestScavRun|TestRules|TestRetired|TestProxyCannot|TestWebhookDown|TestPodsOff' -v` and see each fail for the reason it should before the wiring exists, where that's possible.
- [ ] **Step 2: Make them pass.** Fix product code only through the task that owns it, noting the fix in the report.
- [ ] **Step 3: Run the whole integration suite.** Expected: agent 7, controller 6, server 7, admission 7, all pass, none skipped.
- [ ] **Step 4: Commit** `test: admission end to end`

---

### Task 11: Docs and cleanup

**Files:**
- Modify: `README.md` (users: login, kubectl, `scav run`; operators: register the CLI client, `scav-server k3s authz-config`, the k3s flag, slots, egress), `AGENTS.md` (layout entries for `authz`, `k8sproxy`, `podfw`, `cli/session`, `cli/jobspec`; suite counts 7, 6, 7, 7), `config.example.yml`
- Delete: `spike/admission/scavspike`, `spike/admission/etc`, `spike/admission/up.sh` (keep `FINDINGS.md`)

- [ ] **Step 1: Write the docs.** Every command shown is one that exists.
- [ ] **Step 2: Run** `go build ./... && go vet ./... && go vet -tags integration ./test/integration/ && go test -race ./...` and `gofmt -l .` (empty).
- [ ] **Step 3: Commit** `docs: login, scav run and admission`

## Later

- OS keyring for CLI tokens.
- GitLab inherited groups through its API.
- Constrained impersonation to narrow what the proxy may do while impersonating.
- Short certificate lifetimes (spike in the design doc).
