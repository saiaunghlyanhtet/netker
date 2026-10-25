# Networking

A **network** in netker is a subnet plus a set of rules. A container joins a
network by getting a netkit pair and an address in that subnet. Unlike
Docker, there is no bridge device per network. Every container has its own
pair, and the eBPF datapath decides which containers may talk, using the
network ID stored with each endpoint.

```mermaid
flowchart TB
    subgraph host["host netns"]
        direction TB
        p1["nk…a0<br/>10.87.0.1/32 (gw)"]
        p2["nk…b0<br/>10.87.0.1/32 (gw)"]
        p3["nk…b1<br/>10.99.0.1/32 (gw)"]
        p4["nk…c0<br/>10.99.0.1/32 (gw)"]
        r["routes:<br/>10.87.0.2/32 dev nk…a0<br/>10.87.0.3/32 dev nk…b0<br/>10.99.0.2/32 dev nk…b1<br/>10.99.0.3/32 dev nk…c0"]
    end
    subgraph a["container a"]
        a0["eth0 10.87.0.2/16"]
    end
    subgraph b["container b"]
        b0["eth0 10.87.0.3/16"]
        b1["eth1 10.99.0.2/24"]
    end
    subgraph c["container c"]
        c0["eth0 10.99.0.3/24"]
    end
    a0 === p1
    b0 === p2
    b1 === p3
    c0 === p4
    classDef n1 fill:#dbeafe,stroke:#2563eb
    classDef n2 fill:#dcfce7,stroke:#16a34a
    class p1,p2,a0,b0 n1
    class p3,p4,b1,c0 n2
```

In this picture, `a` and `b` share the default network `netker` (blue), and
`b` and `c` share `lab` (green). `a` can't reach `c`.

## Addressing

For each attachment, netker sets up:

- **In the container:** `ethN` with an address from the network's pool. The
  first attachment gets a default route via the gateway. Later attachments
  get a route to their own subnet only, so traffic for that network leaves
  through the right interface.
- **On the host:** the gateway address as a `/32` on the primary (with
  `noprefixroute`), and a `/32` route to the container through the primary.
  Every primary of a network carries the same gateway address. Linux allows
  this, and it gives each container a reachable gateway and gives the host
  a source address toward it.
- **sysctls:** `rp_filter=0` on the primary and `net.ipv4.ip_forward=1`.

Addresses come from a file-backed pool per network
(`/var/lib/netker/ipam/<network>.json`). The network address, the gateway
and the broadcast address are never handed out. `--ip` picks a specific
address on the first network; `network connect --ip` picks one for the new
attachment.

## The default network

`netker` (10.87.0.0/16, gateway 10.87.0.1, L3) is created the first time a
container needs it, and it can't be removed. Containers use it unless they
pass `--network`.

## Network modes per container

`--network` takes a network name, `host` or `none`:

| Value | Result |
|---|---|
| a network name (repeatable) | `eth0`, `eth1`, ... in that order. The first carries the default route and the published ports. |
| `host` | No new netns; the container shares the host's network. `-p` isn't allowed. |
| `none` | A new netns with only `lo`. `-p` isn't allowed. |

`host` and `none` can't be combined with other networks. A container can be
on at most 10 networks.

## Connecting and disconnecting

```sh
netker network connect [--ip ADDR] NETWORK CONTAINER
netker network disconnect NETWORK CONTAINER
```

Both work on running containers.

- **connect** creates the next free `ethN`. It gets the container's hooks
  too.
- **disconnect** removes the interface. If that interface carried the
  default route, the next remaining interface takes it over. If it carried
  the published ports (it was the first one), they move to the next
  interface.

In both cases, the `/etc/hosts` files of the container and of the other
members of that network are rewritten.

## Names

Every container's `/etc/hosts` lists:

- `localhost`;
- the container itself, at each of its addresses;
- every container that shares a network with it, at its address on that
  network, by **name**, **hostname** and **short ID**.

```text
127.0.0.1   localhost
::1         localhost ip6-localhost ip6-loopback
10.87.0.3   web 1f3c9a2b7d40
10.87.0.2   client 8a71c2d4e5f6
```

The files are rewritten when containers are created, removed, connected or
disconnected. Differences from Docker's embedded DNS:

- Stopped containers stay listed, because they keep their addresses.
- Tools that skip `/etc/hosts`, like `dig`, don't see the names.

`/etc/resolv.conf` is copied from the host. Loopback resolvers, such as
systemd-resolved's `127.0.0.53`, can't be reached from a container's netns.
If the host's file lists only those, netker uses
`/run/systemd/resolve/resolv.conf` (the upstream servers) instead, and if
that fails too, `8.8.8.8` and `1.1.1.1`.

## Isolation options

### Between networks

On the eBPF datapath, every endpoint carries its network's ID (the CRC32 of
the name). When a container sends to another local container, the IDs must
match, or the packet is dropped with `drop-policy`. Replies from published
ports are the exception: a client on another network connected to a host
address, not to the container, so the reply is allowed back.

### `--icc=false`

```sh
netker network create --subnet 10.98.0.0/24 --icc=false isolated
```

Containers on the network can't reach each other directly (`drop-icc`). They
can still reach the outside world, and other containers' **published
ports** through a host address, because those were exposed on purpose.

### `--internal`

```sh
netker network create --subnet 10.97.0.0/24 --internal backend
```

Containers on the network can talk to each other and to the host, but
nothing leaves through an uplink (`drop-policy`), and their published ports
aren't reachable from outside. A container on both an internal and a normal
network still reaches the outside through the normal one.

On the legacy datapath, the same rules are nftables rules in the `forward`
chain of `table ip netker` (and `ip6`).

## L3 and L2 mode

```sh
netker network create --subnet 10.96.0.0/24 --netkit-mode l2 lab2
```

| | `l3` (default) | `l2` |
|---|---|---|
| Device flags | `NOARP`. Frames carry no meaningful MACs. | Ethernet with ARP |
| MACs | none | fixed, derived from the container ID, attachment index and side (locally administered). This stops systemd's `MACAddressPolicy` from rewriting them. |
| Extra checks | none | The source MAC must be the recorded one (`drop-spoof-mac`). ARP must speak for the container's own address and MAC. |
| IPv6 | supported | not yet |

L3 is the netkit default and what Cilium uses. Choose L2 when software in
the container needs Ethernet semantics.

## MTU

`--mtu` sets the MTU of both ends of every pair on the network. The default
is 1500.

## IPv6

A network is dual-stack when it gets a second, IPv6 subnet:

```sh
netker network create --subnet 10.95.0.0/24 --subnet fd00:95::/64 dual
netker run --rm --network dual alpine ip -6 addr show eth0
```

- The prefix length must be between /48 and /120. The gateway defaults to
  the first address (`--gateway` takes one per family). The pool is stored
  as `<network>@v6`.
- Containers get their address, routes and `/etc/hosts` entries from
  netker only: router advertisements, SLAAC and DAD are off. On IPv4-only
  networks, IPv6 is disabled in the container, as Docker does.
- The eBPF datapath forwards, masquerades (NAT66) and publishes ports for
  IPv6 like IPv4. `-p 8080:80` listens on IPv6 too, for dual-stack
  containers. The legacy datapath forwards IPv6 through the host stack and
  publishes IPv4 only.
- Turning on IPv6 forwarding makes Linux ignore router advertisements on
  interfaces with `accept_ra=1`, which would drop the host's own SLAAC
  addresses and default route. netker first moves such interfaces to
  `accept_ra=2`.
- IPv6 isn't supported on L2 networks yet.

## Command summary

```sh
netker network create [--subnet CIDR]... [--gateway IP]... [--internal] [--icc=false] \
                      [--netkit-mode l3|l2] [--mtu N] NAME
netker network ls
netker network inspect NAME...
netker network rm NAME...          # fails while containers are attached
netker network connect [--ip IP] NAME CONTAINER
netker network disconnect NAME CONTAINER
```

`network create` rejects subnets that overlap an existing network. See the
[command reference](../reference/cli.md#netker-network) for all flags.
