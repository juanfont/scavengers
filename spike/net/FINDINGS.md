# Network spike findings

5 December 2026. k3s v1.37.3+k3s1, Tailscale v1.106.4, Headscale v0.29.8, all in Docker. Two Headscale servers stand for Scav's tailnet and a donor's existing one.

Machines that already run Tailscale can join, as long as Scav's tailnet never touches the kernel. A second tailscaled in tun mode breaks the donor's tailnet. Island mode works. The agent joins Scav's tailnet from Go with tsnet, forwards the API server through it, and pods use a bridge on their own node.

## Tun mode fails

tailscaled hardcodes its Linux routing. Table 52, the ip rules from priority 5200 up, its firewall mark and its iptables chain names are constants in `wgengine/router/osrouter/router_linux.go`. A second instance shares all of them with the first. `t-two-tun.sh` shows the result:

| Step | Table 52 on the host |
| --- | --- |
| Donor's tailscaled alone | donor peers via `tailscale0` |
| Scav's tailscaled up as `scav0` | the same donor peers, now via `scav0` |
| Scav's tailscaled down | empty |

Bringing Scav up hijacks the donor's routes, and taking it down deletes them. The baseline probe in that test failed for a harness reason I didn't chase, so the table is the evidence here, not the reachability column.

Addresses collide too. Both tailnets allocate from 100.64.0.0/10. In the island run, `100.64.0.1` was the API server on Scav's tailnet and a donor peer on the other one, on the same host. With Headscale's sequential allocation that collision is close to certain.

k3s's own `--vpn-auth` integration assumes it owns the host's only Tailscale. It runs `tailscale up` against the default socket, hardcodes `tailscale0`, and runs `tailscale down` on shutdown (`pkg/vpn/vpn.go`, `pkg/agent/flannel/setup.go`). Its data path is still the good one for a future pod network. Each node advertises its pod subnet as a route, so packets are wrapped once.

## Island mode

```
kn-agent
  tailscaled      donor's, kernel, tailscale0, untouched
  fwd             tsnet node on Scav's tailnet, UDP 41642, no interface
                  127.0.0.1:16443 -> server's Scav tailnet address
  iptables        DNAT 198.18.0.1:6443 -> 127.0.0.1:16443
  k3s agent       --server https://198.18.0.1:6443
  pods            bridge cni0 on the node's podCIDR, flannel off
kn-srv
  k3s server      --advertise-address 198.18.0.1 on a dummy interface
                  --flannel-backend=none
```

198.18.0.0/15 is the benchmarking range, so the virtual address can't collide with a tailnet or a LAN. The agent's only TCP path to the server is the forwarder, enforced by dropping TCP to the server's Docker address.

| Check | Result |
| --- | --- |
| Agent joins, node Ready | Pass |
| `kubectl logs` and `kubectl exec` on a pod on the agent | Pass |
| Host reaches a peer on the donor's tailnet | Pass |
| Host can't reach Scav's tailnet | Pass |
| Pod reaches the bucket on the node's LAN | Pass |
| Pod reaches the donor's tailnet with no policy | Yes, which is the risk below |
| With default deny, pod reaches only the bucket | Pass. Donor tailnet, host LAN address, server tailnet and virtual addresses all blocked |

## What we learned

**k3s's proxy support stops at the load balancer.** `K3S_AGENT_HTTP_PROXY_ALLOWED` covers API traffic, but the agent's websocket tunnel uses a plain dialer (`pkg/agent/tunnel/tunnel.go:381`). That tunnel carries `logs`, `exec` and every other API-server-to-kubelet call. The DNAT and forwarder pair is transparent to all of it.

**A borrower's pod can reach the donor's private tailnet.** The bridge masquerades pod traffic, the host routes 100.64.0.0/10 out `tailscale0`, and Tailscale's forward chain accepts it. Default-deny stops it. The agent's host firewall must also drop pod traffic leaving through any tailnet interface, since a donor's tailnet can carry subnet routes to their whole home network.

**Island mode gives up cross-node pod traffic.** Services that point at pods on another node don't work, so tenant pods can't use CoreDNS on the server. v0.1 Jobs are single pods that talk to DNS, the bucket and the mirror, so they get the node's resolver with `dnsPolicy: Default`. Multi-pod workloads will need a real pod network later, and k3s's route-per-node data path on Scav's own address range is the candidate.

**tsnet replaces the second tailscaled.** The first island run used a userspace tailscaled and its HTTP proxy. The second used `fwd` with tsnet in-process, and the control path checks passed the same way. The agent can be one binary with no daemon of its own for the tailnet. tsnet gets a fixed UDP port, 41642, so it never competes with a machine's own tailscaled for 41641. `tailscale.com` v1.106.4 needs Go 1.27.4, which raised the module's minimum.

**The donor-tailnet checks flap in this setup, and Scav isn't the cause.** The containers have no internet, so the donor's tailscaled can't reach STUN or DERP. Its netcheck fails every few seconds, it rebinds to a new UDP port, and peers hold a stale endpoint until disco catches up. Stopping `fwd` for 30 s left the rebind rate unchanged at about one every 2 s. On a machine with internet this loop doesn't happen. The checks in the table each passed at least once.

**The tailnet now only carries agent-initiated control traffic.** Everything in island mode is a connection from the agent to the server. A tailnet still keeps the API server off the internet and gets through networks that only allow 443, but it's no longer what makes the cluster work. Whether v0.1 needs one is a fair question.

## Open

- DNS on hosts using systemd-resolved, where `/etc/resolv.conf` points at 127.0.0.53. Kubelet has to be pointed at the real upstreams. Untested.
- Forced relay. Headscale's embedded DERP needs HTTPS, which this spike didn't set up.
- The host firewall rule for tailnet interfaces, written and tested.

## Running it

```
CGO_ENABLED=0 go build -o <netbin>/fwd ./spike/net/fwd
spike/net/up.sh <netbin> <airgap-images-dir>
spike/net/tests.sh
spike/net/t-two-tun.sh <netbin>
```

`<netbin>` holds `headscale`, `tailscale`, `tailscaled` and `fwd`.
