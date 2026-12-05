# Server spike findings

5 December 2026. Headscale from `main` (v0.29.1-0.20261204150413-9597398856d5) embedded in a Go binary next to tsnet, k3s v1.37.3+k3s1 bootstrap tokens, and juango v0.5.0. Everything ran in Docker.

The one-binary server works. Headscale from `main` runs in-process, a tsnet node in the same process serves a port on the tailnet, and agents join with a pre-auth key minted through Headscale's state API. k3s bootstrap tokens give a single-use join. juango builds in the same module.

## Embedded Headscale

Headscale `main` has the API an embedder needs:

```go
loaded, err := config.Load(path, true, os.Environ())
app, err := hscontrol.NewHeadscale(ctx, loaded.Config)
go app.Serve(ctx)                 // stops when ctx is cancelled
st := app.GetState()               // CreateUser, CreatePreAuthKey, ListUsersWithFilter
app.Change(ch)                     // after a state change that returns one
```

`Serve` still catches SIGINT and SIGTERM and cancels its own context, and ignores SIGHUP until it takes it for policy reloads. Inside the Scav server that's harmless, since the server stops on the same signals.

| Check | Result |
| --- | --- |
| First join of a fresh client, then a dial to the server's tailnet port | 2.2 s |
| Client restarted with its saved state | 1.6 s, or 3.2 s when `Up` returns from saved state (see below) |
| Server restarted, client dials again | 1.5 s; the user and the server's node survive the restart |
| Six restarts of the client in a row | 6 of 6 |

These numbers need Headscale's embedded DERP. With only a placeholder DERP map, the first dial took 25 s and restarts didn't recover at all. For tests, `HEADSCALE_DEBUG_INSECURE_TLS_LISTEN_ADDR` serves DERP over TLS with a self-signed certificate that clients accept. Production needs a real certificate on the server's HTTPS address.

## Versions move together

Headscale pins `tailscale.com`, `github.com/tailscale/wireguard-go` and `gvisor.dev/gvisor`, and they have to stay together. Our module now uses exactly Headscale `main`'s pins:

| Module | Version |
| --- | --- |
| github.com/juanfont/headscale | v0.29.1-0.20261204150413-9597398856d5 |
| tailscale.com | v1.105.0-pre.0.20261112091541-a2da5fbcaa53 |
| github.com/tailscale/wireguard-go | v0.0.0-20261110220948-9e10ef9af415 |
| gvisor.dev/gvisor | v0.0.0-20260915211658-a6f909f08a72 |

Compiling Headscale v0.29.8 against `tailscale.com` v1.106.4 builds cleanly, but the WireGuard hybrid handshake between peers never completes. 16 attempts in 90 s all failed. A stock v0.29.8 binary with v1.106.4 clients worked in the network spike, so the break comes from compiling Headscale against a newer `tailscale.com` than it pins. The agent's tsnet comes along for the ride, since it's the same module. Upgrading Tailscale means upgrading Headscale.

## tsnet `Up` can return early

When a tsnet node starts from saved state, `Up` returns in about 20 ms, before the node can reach its peers. A dial issued then can hang for its whole context instead of retrying. The agent's forwarder must dial with short per-attempt timeouts (3 s worked) and retry. With that, a restart from saved state connects in about 3.2 s.

Two tsnet nodes on the same host never completed a handshake in this setup, with embedded or external Headscale. Across containers they work. The real topology never puts the server and an agent on one host, so I didn't chase it.

## Single-use k3s join

```
k3s token create --ttl 10m --description "scav enrolment for machine m-1"
```

| Check | Result |
| --- | --- |
| Agent joins with the bootstrap token | Pass |
| Token format | `K10<CA hash>::<id>.<secret>`, so it carries the cluster CA's hash |
| Token deleted, a second agent tries it | Refused: "not authorized" |
| Token deleted, the joined agent restarts | Pass. It reconnects with its stored client certificates |

Open: whether the agent's client certificates can be renewed once the bootstrap token is gone. k3s certificates last up to a year.

## juango

juango v0.5.0's `auth`, `admin` and `database` packages build in the same module as Headscale `main`. Both use modernc SQLite, resolved to v1.62.0. juango brings OIDC login, sessions, admin mode with audit logging, and a Vite/React frontend. Asynq background jobs need Redis and are optional.
