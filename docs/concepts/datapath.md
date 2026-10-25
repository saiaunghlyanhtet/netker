# Datapath

This page explains how packets move between containers, the host and the
outside world. It covers the netkit device, the BPF programs netker attaches,
and each path a packet can take.

## netkit in brief

netkit (`drivers/net/netkit.c`, Linux 6.7+) is a virtual device pair built
for BPF, written for Cilium by Daniel Borkmann and Nikolay Aleksandrov. Like
a veth pair, one end stays in the host and the other goes into the
container. The differences are what make it fast and safe:

| | veth | netkit |
|---|---|---|
| Programs | tc on either device, attached from either side | BPF programs are part of the device and run in its transmit routine. They can only be attached through the **primary**, from the host. |
| Leaving a container | xmit → backlog queue → softirq on the host side → tc ingress | The container's xmit runs the BPF program directly, already switched into the host netns. There is no backlog queue and no second pass through the stack. |
| Without a program | forwards | policy per side: `forward` or `blackhole` |
| L2 / L3 | always Ethernet with ARP | `l3` (no ARP, the default) or `l2` |

netker names the two ends from the host's point of view:

- **primary**: in the host netns, named `nk<id><n>`. Every program is
  attached here, so the container can't see or remove them.
- **peer**: in the container netns, renamed to `eth0`, `eth1`, ...

netkit has two attach points, both reached through the primary:

| Attach type | Runs when | netker's program |
|---|---|---|
| `BPF_NETKIT_PEER` | the container transmits on its `ethN` | `nk_from_container` |
| `BPF_NETKIT_PRIMARY` | something transmits on the primary, toward the container | `nk_to_container` |

Programs on one attach point form a chain (bpf_mprog). netkit runs them in
order and stops at the first verdict that isn't `NETKIT_NEXT`. A `NEXT` at
the end of the chain counts as `PASS`. netker's programs return `NEXT`
whenever they let a packet through, so that [hooks](../hooks.md) attached
after them still run.

```mermaid
flowchart LR
    subgraph ctr["container netns"]
        app["process"] --> eth0["eth0 (peer)"]
    end
    subgraph host["host netns"]
        prim["nk…0 (primary)"]
        stack["host stack"]
        up["uplink (eth0 / wlan0)"]
    end
    eth0 -- "xmit: BPF_NETKIT_PEER<br/>nk_from_container" --> prim
    prim -- "xmit: BPF_NETKIT_PRIMARY<br/>nk_to_container" --> eth0
    prim <--> stack <--> up
```

## The programs

The datapath is one BPF object (`bpf/netker.c`), compiled into the binary.

| Program | Section | Attached to | Job |
|---|---|---|---|
| `nk_from_container` | `netkit/peer` | each pair, `BPF_NETKIT_PEER` | Everything a container sends: anti-spoofing, isolation between networks and `--icc=false`, forwarding to local containers, SNAT to uplinks, hairpin to published ports, replies from published ports. |
| `nk_to_container` | `netkit/primary` | each pair, `BPF_NETKIT_PRIMARY` | Traffic for the container that came through the host stack or a local redirect. It is delivered only if it's addressed to this container; multicast and broadcast are dropped. |
| `nk_from_world` | `tcx/ingress` | each uplink | Replies to masqueraded flows, and connections to published ports. Both are translated and sent straight into the container with `bpf_redirect_peer`. |
| `nk_from_lo` | `tcx/ingress` | `lo` | The host connecting to one of its own non-loopback addresses on a published port. |
| `nk_sock_connect4` | `cgroup/connect4` | root cgroup | `connect()` to `127.0.0.0/8` on a published port is rewritten to the container's address. |
| `nk_sock_connect6` | `cgroup/connect6` | root cgroup | The same for `[::1]`. |

All links are BPF links, pinned in bpffs. They survive netker exiting, and
an upgrade can replace them atomically.

## Packet walks

Each walk shows the verdicts and the drop reasons that
[`net trace`](../observability.md#net-trace) and `stats --net` report.

### Container to container (same network)

```mermaid
sequenceDiagram
    participant A as container A (eth0)
    participant PA as primary A
    participant PB as primary B
    participant B as container B (eth0)
    A->>PA: xmit (nk_from_container)
    Note over PA: src in netker_endpoints and on this device? (else drop-spoof)<br/>dst is a local endpoint<br/>same netid? (else drop-policy)<br/>--icc=false? (drop-icc)<br/>decrement TTL, set MACs
    PA->>PB: bpf_redirect(primary B)  [forward-local]
    Note over PB: nk_to_container<br/>dst is this container? (else drop-not-ours)
    PB->>B: delivered into B's netns  [deliver]
```

The host stack, the routing table and netfilter are never involved. The
redirect goes to the destination's primary, and transmitting there makes
netkit switch the packet into B's namespace. `bpf_redirect_peer` can't be
used for this: it only works from tc ingress, and `nk_from_container` runs
on netkit's transmit path.

### Container to the internet

```mermaid
sequenceDiagram
    participant A as container (10.87.0.2)
    participant P as primary
    participant U as uplink (192.0.2.10)
    participant N as server 198.51.100.7
    A->>P: SYN 10.87.0.2:40000 → 198.51.100.7:443
    Note over P: nk_from_container<br/>bpf_fib_lookup(SRC) → uplink, source 192.0.2.10<br/>allocate NAT port in 61000–65535<br/>rewrite source, decrement TTL
    P->>U: bpf_redirect_neigh  [snat]
    U->>N: SYN 192.0.2.10:61234 → 198.51.100.7:443
    N->>U: SYN-ACK → 192.0.2.10:61234
    Note over U: nk_from_world (tcx ingress)<br/>netker_nat lookup (SNAT_IN)<br/>rewrite destination
    U->>A: bpf_redirect_peer(primary)  [rev-snat]
```

- `bpf_fib_lookup` chooses the uplink and the source address the host would
  use. `bpf_redirect_neigh` lets the kernel's neighbour table resolve the
  next hop's MAC.
- On the way back, `bpf_redirect_peer` moves the packet from the uplink's
  tc ingress directly into the container's netns. It doesn't go through the
  backlog queue, and the host stack doesn't see it.
- Packets that the BPF code doesn't translate fall through to the host
  stack (`pass-stack`). These include fragments, protocols other than
  TCP/UDP/ICMP echo, uplinks without an address, and unreachable routes.
  nftables masquerade handles them.
- On `--internal` networks, a packet that would leave through an uplink is
  dropped with `drop-policy`.

### Outside world to a published port

```mermaid
sequenceDiagram
    participant C as client 203.0.113.5
    participant U as uplink (192.0.2.10)
    participant P as primary
    participant W as web (10.87.0.3:80)
    C->>U: SYN → 192.0.2.10:8080
    Note over U: nk_from_world<br/>netker_ports lookup (exact address, then wildcard if the address is local)<br/>record reply translation (DNAT_REPLY)<br/>rewrite destination to 10.87.0.3:80
    U->>W: bpf_redirect_peer  [dnat]
    W->>P: SYN-ACK 10.87.0.3:80 → 203.0.113.5
    Note over P: nk_from_container<br/>DNAT_REPLY entry: source back to 192.0.2.10:8080
    P->>U: bpf_redirect_neigh  [rev-dnat]
    U->>C: SYN-ACK 192.0.2.10:8080 → 203.0.113.5
```

### The host to a published port

There are three cases, each handled at a different hook:

| Client connects to | Handled by | How |
|---|---|---|
| `127.0.0.1:8080`, `[::1]:8080` | `nk_sock_connect4/6` | The socket's destination is rewritten at `connect()` time, so the connection goes straight to the container. There is no NAT and no reply translation. A DNAT would leave a loopback source address the container couldn't reply to. |
| `192.0.2.10:8080` (one of the host's own addresses) | `nk_from_lo` | Local traffic is looped through `lo`. tcx ingress on `lo` translates it like `nk_from_world` does. The reply is turned back and injected into `lo` ingress, which is why netker sets `net.ipv4.conf.lo.accept_local=1`. |
| another container's view of `192.0.2.10:8080` | `nk_from_container` (hairpin) | The FIB says the destination is local, and `netker_ports` has an entry, so the packet is translated and redirected straight to the owning container. |

### Container to the host

When the destination is one of the host's own addresses (for example, the
gateway) and no published port matches, `nk_from_container` returns
`NEXT`, and netkit hands the packet to the host stack (`pass-stack`). The
same happens for ARP on L2 networks (`pass-arp`) after the sender address
is checked.

## Maps

All state is in pinned maps under `/sys/fs/bpf/netker/maps`:

| Map | Type | Key → value | Written by |
|---|---|---|---|
| `netker_endpoints` | hash, 64k | container IPv4 → endpoint (primary and peer ifindex, network ID, flags, MACs) | netker on attach and detach |
| `netker_endpoints6` | hash, 64k | container IPv6 → endpoint | netker |
| `netker_ports` / `netker_ports6` | hash, 16k | (host address or wildcard, port, protocol) → container address, port, primary | netker on `-p` |
| `netker_nat` / `netker_nat6` | LRU hash, 256k | flow (with direction) → translated address and port | BPF |
| `netker_metrics` | per-CPU hash | (primary ifindex, direction, reason) → packets, bytes | BPF |
| `netker_config` | array | host netns cookie, NAT port range | netker |
| `netker_events` | perf event array | trace and drop events | BPF |
| `netker_trace`, `netker_trace_ifindex` | array, hash | the tracing lease and the containers being traced | `net trace` |

The network ID is the CRC32 of the network's name. The endpoint flags are
`internal`, `no-icc` and `l2`. See the [BPF reference](../reference/bpf.md)
for the full layouts.

```mermaid
flowchart LR
    subgraph progs["programs"]
        fc[nk_from_container]
        tc[nk_to_container]
        fw[nk_from_world / nk_from_lo]
        sc[nk_sock_connect4/6]
    end
    ep[(endpoints)]
    po[(ports)]
    na[(nat)]
    me[(metrics)]
    ev[(events)]
    fc --> ep & po & na & me & ev
    tc --> ep & me & ev
    fw --> ep & po & na & me & ev
    sc --> po & me
    cli["netker CLI"] -- "attach / publish / detach" --> ep & po
    cli -- "status / stats" --> me
    cli -- "net trace" --> ev
```

## Datapath modes

`NETKER_DATAPATH` decides which datapath new endpoints use:

| Value | Behaviour |
|---|---|
| `auto` (default) | eBPF if the programs load, otherwise legacy. As real root in the initial user namespace, a load failure prints a warning, because it hides a real problem such as a verifier rejection. Pinned maps with an old layout are an error, not a fallback: see [Upgrading](../operations.md#upgrading-the-datapath). |
| `ebpf` | eBPF or an error. |
| `legacy` | Always legacy. |

Both datapaths use the same netkit pairs, addresses and routes. They differ
in who moves the packets:

| | eBPF | legacy |
|---|---|---|
| Peer policy without a program | `blackhole` (fail closed) | `forward` |
| Container ↔ container | BPF redirect | host routing, between primaries |
| Isolation, `--icc=false`, `--internal` | BPF | nftables `forward` rules in `table ip netker` / `table ip6 netker` |
| Masquerade | BPF SNAT, with nftables as a fallback for what BPF passes | nftables `masquerade` |
| Published ports | BPF on uplinks, `lo` and `connect()` | nftables DNAT in `prerouting` / `output` (IPv4 only, not via `127.0.0.1`) |
| Observability | `net trace`, drop reasons, per-reason counters | interface counters only |
| Needs | root in the initial user namespace, bpffs; nftables only for the masquerade fallback | nftables |

Each endpoint records its datapath (`"datapath": "ebpf"`). A container keeps
the datapath it was created with.

## Design notes

- **One redirect per hop.** Leaving the container costs one program run on
  the container's xmit and one redirect. Entering costs one tcx program on
  the uplink and one `redirect_peer`. In the common case nothing goes
  through the host stack, a bridge or netfilter.
- **Everything through the primary.** Programs are attached through the
  primary's ifindex, in the host netns. A process inside the container,
  even with `CAP_NET_ADMIN` there, can't detach them.
- **Small stack.** The verifier limits a call chain to 512 bytes of stack.
  The IPv4 and IPv6 paths, host ingress, the NAT allocators and `to_local`
  are separate non-inlined BPF functions. The 64-byte FIB parameters live in
  a per-CPU scratch map.
- **Counted, then traced.** Every verdict increments `netker_metrics` with a
  reason. Drops are always sent to `netker_events`. Other verdicts are sent
  only while a tracer holds the lease, so tracing costs nothing when no one
  is watching.
