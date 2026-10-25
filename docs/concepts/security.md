# Security model

This page lists what netker's networking enforces against a container, what
it assumes, and what it doesn't cover yet.

## Threat model

A container's processes are untrusted. They may run as root inside the
container and hold `CAP_NET_ADMIN` in its network namespace, so they can
change addresses, MACs, routes and ARP, and craft raw packets. The host,
netker itself and the user who runs netker (root) are trusted.

## What the eBPF datapath enforces

| Property | How | Drop reason |
|---|---|---|
| The datapath can't be bypassed | The peer's netkit policy is `blackhole`: if no program is attached, the container's packets are dropped. Programs are attached through the primary in the host netns, which the container can't reach. | none (netkit drops) |
| No IP spoofing | The source address must be an endpoint, and it must be the endpoint of the device the packet came from. | `drop-spoof` |
| No MAC spoofing (L2) | The source MAC must be the recorded peer MAC. ARP must claim the container's own IP and MAC, so it can't poison the host's ARP cache. | `drop-spoof-mac`, `drop-spoof` |
| Network isolation | Container-to-container traffic requires the same network ID. | `drop-policy` |
| `--icc=false` | No container-to-container traffic within the network. | `drop-icc` |
| `--internal` | Nothing leaves through an uplink, and nothing reaches the container from outside. | `drop-policy` |
| Only its own traffic is delivered | `nk_to_container` delivers a packet only if its destination is this container's address. | `drop-not-ours` |
| No broadcast or multicast flooding | Multicast and broadcast toward a container are dropped. There is no shared L2 segment. | `drop-mcast` |
| Only IP and ARP | Other EtherTypes from a container are dropped. | `drop-proto` |
| No smuggled metadata | The peer is created with `scrub DEFAULT`, so `skb->mark` and priority set inside the container are cleared before the packet reaches the host. The primary uses `scrub NONE`, so host-side marks stay. | none |

Every drop is counted per container and reason, and sent to
[`net trace --drops`](../observability.md#net-trace).

## On the legacy datapath

The legacy datapath has no BPF program, so the peer's policy is `forward`.
Isolation, `--icc=false` and `--internal` are enforced by nftables rules in
the `forward` chain. **There is no per-container anti-spoofing**: the rules
match subnets, not devices, and the reverse-path filter is off on primaries
(`rp_filter=0`, which both datapaths need because of the shared gateway
address). A container can send with another address from its subnet. Use the eBPF datapath when
containers are untrusted.

## User hooks are trusted

[BPF hooks](../hooks.md) are run as root. They're attached in the same chain
as netker's programs, so a hook before netker that returns `NETKIT_PASS` or
`NETKIT_REDIRECT` skips anti-spoofing, isolation and NAT for those packets.
Only attach hooks you trust, as you would any root-loaded BPF program.

## Host exposure

- Published ports are reachable from every network the host is on, unless
  you bind them to an address with `-p ADDR:...`.
- Host firewalls are bypassed for traffic the datapath translates. See
  [NAT and published ports](nat-and-ports.md#netfilter-is-bypassed).
- A container can reach the host's own addresses through the gateway
  (`pass-stack`), like on Docker. Filter on the host's INPUT path if you
  need to restrict that.
- netker sets `net.ipv4.ip_forward=1`, `net.ipv4.conf.lo.accept_local=1`
  (eBPF), and IPv6 forwarding for IPv6 networks.

## Not covered yet

- No seccomp profile, and no CPU, memory or PID limits for containers.
- No rootless mode. Everything except `system check` needs root, and the
  eBPF datapath needs root in the initial user namespace.
- The pinned maps under `/sys/fs/bpf/netker` are only as protected as
  bpffs's permissions. Anyone who can write them can change the datapath.
