# Admission spike findings

k3s v1.37.3+k3s1 in Docker, one server and one agent. `scavspike` runs the
authorization webhook and an impersonating proxy on the server host.

## Users reach the API through scav-server

The API server is off the network, so users can't reach it. `scav-server`
proxies `/k8s/` on the portal's HTTPS port. It maps the user's token to
`oidc:<email>` and a `scav:<team>` group, strips every `Impersonate-*`
header the client sent, and forwards as its own service account with
impersonation headers. A plain `httputil.ReverseProxy` with
`FlushInterval: -1` was enough.

| Check | Result |
|---|---|
| `kubectl auth whoami` | `oidc:alice@example.org`, groups `scav:team-a`, `system:authenticated` |
| Other team's namespace, nodes | Forbidden, error names the real user |
| Client sends `--as-group=system:masters` | Stripped, request runs as the user |
| Bad token | 401, kubectl asks to log in |
| `apply`, `get -w` | Work |
| `logs -f` | Streams live |
| `exec`, `exec -i`, `exec -it` | Work, WebSocket upgrade over HTTP/1.1 |
| `port-forward` | Works, WebSocket upgrade |

k3s needs no OIDC configuration. The server owns identity and the group to
team mapping.

## The proxy's token is powerful

RBAC can restrict impersonated groups by name, and that holds. It can't
restrict users by prefix. With only RBAC, the proxy's token impersonated
`system:kube-controller-manager`, which RBAC binds by user name, and listed
every secret in the cluster.

Fix: a second webhook authorizer that matches only the proxy's identity
and denies impersonating any user outside `oidc:` and any group outside
`scav:`. It uses `failurePolicy: Deny`, so with the webhook down the proxy
can do nothing. That's fine, since the webhook and the proxy are the same
process.

k3s v1.37 has constrained impersonation on (`impersonate-on:user-info:<verb>`
appears in errors). It could narrow what the proxy may do while
impersonating. Not needed for v0.1.

## Retired nodes are refused by the webhook

`--kube-apiserver-arg=authorization-config=...` works on k3s v1.37. k3s
logs that it drops its own `authorization-mode` and the server comes up
normally. Authorizers in order: `scav` webhook (matches `'system:nodes' in
request.groups`, `failurePolicy: NoOpinion`), `scav-proxy` webhook, Node,
RBAC.

| Check | Result |
|---|---|
| Webhook calls, 2 nodes, 60 s | 11, thanks to the decision cache |
| Retire to refused | 5.0 s, equal to `unauthorizedTTL: 5s` |
| Retired node: own Node, pods, secrets, `/version` | All refused, reason `scav: node adm-agent is retired` |
| Un-retire | Works again after the cache expires |
| Webhook down | Nodes and admin keep working, no added latency (local refused connection) |
| Webhook down, retired node | Gets in. Only the network keeps it out. `apiserver_authorization_webhook_evaluations_fail_open_total` counts these |

## Admission policies

All on the API server, no webhooks to run.

- `ValidatingAdmissionPolicy` on Jobs in namespaces labelled `scav.dev/tenant`.
  `kubectl apply` fails with the rule named, for example `scav rule
  reclaim-policy: podFailurePolicy needs an Ignore rule on condition
  scav.dev/Reclaimed`.
- Bare Pods from users are refused. Job pods are created by a `system:`
  identity and pass. The plan should pin the exact name.
- `MutatingAdmissionPolicy` is v1 in k3s v1.37. It sets
  `runtimeClassName: scav` on every tenant pod, and the validating policy
  refuses Jobs that set their own.

## Not tested

Real OIDC token validation and refresh (library work), Kueue together with
these policies, many nodes on the webhook, and the proxy under load.

## Carried into the product

- The spike's proxy set the identity headers before `httputil.ReverseProxy` removed hop-by-hop headers. A client's `Connection` header could name them and strip them. The product sets them in `Rewrite` and refuses such requests.
- The spike assumed a firewall in the filter table could drop pod traffic. kube-router's filter jumps accept pod traffic first, so the pod firewall lives in mangle.
