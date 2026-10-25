# NAT and published ports

This page covers how the eBPF datapath masquerades container traffic and
exposes container ports on the host. For the legacy datapath, which uses
nftables, see [Datapath modes](datapath.md#datapath-modes).

## Masquerading (SNAT)

When a container sends to an address that isn't a local container or a host
address, `nk_from_container`:

1. asks the FIB for the route, with `BPF_FIB_LOOKUP_SRC` so the kernel also
   picks the source address the host would use on that uplink;
2. finds or allocates a NAT port for the flow;
3. rewrites the source address and port, fixes the checksums, and decrements
   the TTL;
4. sends the packet out of the uplink with `bpf_redirect_neigh`, which
   resolves the next hop's MAC.

### NAT table

Each flow is stored in `netker_nat` (`netker_nat6` for IPv6) under two keys:

| Direction | Key (as seen on the wire) | Value |
|---|---|---|
| `SNAT_OUT` | container addr:port → remote addr:port | host addr:NAT port |
| `SNAT_IN` | remote addr:port → host addr:NAT port | container addr:port and primary ifindex |

`nk_from_world` looks up `SNAT_IN` for every TCP, UDP or ICMP echo packet
arriving on an uplink. For ICMP echo, the identifier is used as both ports.

### Port allocation

- NAT ports come from **61000–65535**.
- netker tries up to 32 random ports per new flow. The `SNAT_IN` entry is
  inserted with `BPF_NOEXIST`, so it doubles as the "in use" marker for that
  remote address and port. The same NAT port can be reused for different
  remotes.
- When all 32 tries collide, the packet is dropped with
  `drop-nat-exhausted`.

`system check` warns when the host's `net.ipv4.ip_local_port_range`
overlaps 61000–65535, because a host connection could then collide with a
masqueraded one. The Linux default (32768–60999) doesn't overlap.

### Limits

- The NAT map is an LRU with 256k entries. It doesn't track TCP state or
  timeouts: idle flows are evicted only when the map is full.
- ICMP errors for masqueraded flows (for example, port unreachable) aren't
  translated back.
- Packets the BPF code can't translate are passed to the host stack, and
  nftables masquerade handles them. These include fragments, other
  protocols, IPv6 with extension headers, and uplinks without a source
  address.

## Published ports

```sh
netker run -d -p 8080:80 nginx                 # every host address, TCP
netker run -d -p 127.0.0.1:8080:80 nginx       # one IPv4 address
netker run -d -p [::1]:8080:80 nginx           # one IPv6 address
netker run -d -p 5353:53/udp coredns/coredns   # UDP
netker port CONTAINER                          # list them
```

The syntax is `[ip:]hostPort:containerPort[/tcp|udp]`, with an IPv6 host
address in brackets.

- Ports go to the container's **first** network address.
- Without a host address, the mapping applies to every host address: IPv4,
  and IPv6 when the container has an IPv6 address.
- On disconnect, the ports move to the next network.

Each mapping becomes an entry in `netker_ports` (or `netker_ports6`):

```text
key   (host address or 0 = any, host port, protocol)
value (container address, container port, container's primary ifindex)
```

An exact host address is looked up first. The wildcard entry only matches
if the destination is one of the host's own addresses, which the FIB
reports as "not forwarded".

### Who connects, and which program answers

```mermaid
flowchart LR
    ext["client on the network"] -->|"192.0.2.10:8080"| up["uplink<br/>nk_from_world"]
    hostlo["host process"] -->|"127.0.0.1:8080"| cg["connect() hook<br/>nk_sock_connect4"]
    hostip["host process"] -->|"192.0.2.10:8080"| lo["lo<br/>nk_from_lo"]
    other["other container"] -->|"192.0.2.10:8080"| fc["its primary<br/>nk_from_container (hairpin)"]
    up -->|"DNAT, redirect_peer"| web["web 10.87.0.3:80"]
    lo -->|"DNAT, redirect_peer"| web
    fc -->|"DNAT, redirect"| web
    cg -->|"socket now points at 10.87.0.3:80"| web
```

| Client | Hook | Translation | Reply path |
|---|---|---|---|
| outside the host | `nk_from_world` on the uplink | DNAT to the container, records a `DNAT_REPLY` entry | `nk_from_container` restores the original address and port (`rev-dnat`) and sends the reply out of the uplink |
| a host process, via `127.0.0.1` or `[::1]` | `nk_sock_connect4/6` | `connect()` itself is redirected. No packet is rewritten. | plain routing |
| a host process, via one of the host's addresses | `nk_from_lo` | DNAT, as from outside | reply restored, then injected into `lo` ingress |
| another container, via a host address | `nk_from_container` (hairpin) | DNAT, then redirect to the target's primary | `rev-dnat` back to the client container |

#### Why `connect()` for loopback

After a DNAT, a packet from `127.0.0.1` would arrive in the container with a
loopback source, and the container couldn't reply to it. Rewriting the
socket's destination in `connect()` avoids NAT altogether. This covers TCP
and connected UDP. Unconnected UDP (`sendto` without `connect`) to
`127.0.0.1:<port>` isn't redirected yet.

#### Why `lo accept_local`

When the host connects to its own address, the reply's source is that
address, and it arrives back through `lo`. Linux drops packets whose source
is a local address unless `accept_local` is set on the receiving device. On
first use, netker saves the old value of `net.ipv4.conf.lo.accept_local` in
`/run/netker/lo-accept-local.orig` and sets it to 1.
`netker system datapath reset-host` restores it.

### Published ports and network options

- `--internal`: the container's ports aren't reachable from outside. The
  host can still reach them through `lo`.
- `--icc=false`: other containers on the same network can still reach the
  container's published ports through a host address.

## Netfilter is bypassed

As with Cilium's eBPF host routing, packets the datapath translates and
redirects never pass netfilter. Host firewalls such as firewalld or your own
nftables policy don't see container traffic, and they can't block published
ports. `system check` warns when firewalld is active, because its forward
policy still applies to anything that falls back to the host stack.
