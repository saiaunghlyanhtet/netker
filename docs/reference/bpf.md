# BPF programs, maps and drop reasons

The sources are in [bpf/](../../bpf):

- `netker.c`: the programs;
- `lib/common.h`: verdicts and reasons;
- `lib/maps.h`: maps, plus helpers;
- `lib/l4.h`: L4 parsing and rewriting;
- `lib/nat.h` and `lib/nat6.h`: SNAT allocation.

## Programs

| Program | Section | Attach type | Pinned link |
|---|---|---|---|
| `nk_from_container` | `netkit/peer` | `BPF_NETKIT_PEER` on each primary | `links/<cid>/<hostIf>-peer` |
| `nk_to_container` | `netkit/primary` | `BPF_NETKIT_PRIMARY` on each primary | `links/<cid>/<hostIf>-primary` |
| `nk_from_world` | `tcx/ingress` | `BPF_TCX_INGRESS` on each uplink | `host/uplink-<ifname>` |
| `nk_from_lo` | `tcx/ingress` | `BPF_TCX_INGRESS` on `lo` | `host/loopback` |
| `nk_sock_connect4` | `cgroup/connect4` | `BPF_CGROUP_INET4_CONNECT` on the root cgroup | `host/connect4` |
| `nk_sock_connect6` | `cgroup/connect6` | `BPF_CGROUP_INET6_CONNECT` on the root cgroup | `host/connect6` |

Paths are relative to `/sys/fs/bpf/netker` (`NETKER_BPFFS`).

## Verdicts

The netkit and tcx verdicts share their values:

| Name | Value | netkit meaning |
|---|---|---|
| `NETKIT_NEXT` | -1 | Run the next program. At the end of the chain, pass. |
| `NETKIT_PASS` | 0 | Pass now, and skip the rest of the chain. |
| `NETKIT_DROP` | 2 | Drop. |
| `NETKIT_REDIRECT` | 7 | The program called `bpf_redirect*()`. |

netker's programs return `NETKIT_NEXT` (`NK_PASS`) for "let it through",
so that hooks attached after them run.

## Reasons

Every verdict is counted in `netker_metrics` under a reason. Codes of 10
and above are drops; drops are always sent to `netker_events`.

| Code | Name | Direction | Meaning |
|---|---|---|---|
| 1 | `forward-local` | egress | Redirected to another container on this host. |
| 2 | `pass-stack` | egress | Handed to the host stack: to a host address, an unroutable destination, or something BPF doesn't translate (fragments, other protocols, TTL expiring). |
| 3 | `pass-arp` | egress | A valid ARP packet from an L2 container. |
| 4 | `deliver` | ingress | Delivered into the container by `nk_to_container`. |
| 5 | `snat` | egress | Masqueraded and sent to an uplink. |
| 6 | `rev-snat` | ingress | A reply to a masqueraded flow, sent into the container. |
| 7 | `dnat` | ingress | A connection to a published port, translated to the container. Also counted by the `connect()` hooks. |
| 8 | `rev-dnat` | egress | The container's reply on a published port, translated back. |
| 10 | `drop-spoof` | egress | The source IP isn't the container's address on this interface. Also: ARP claiming another address. |
| 11 | `drop-policy` | egress | The destination is a container on another network, or the packet would leave an `--internal` network. |
| 12 | `drop-not-ours` | either | The destination is not this container (for example, a stale or wrong route), or a hairpin target that isn't an endpoint. |
| 13 | `drop-proto` | egress | Not IPv4, IPv6 or ARP. |
| 14 | `drop-malformed` | either | Truncated headers, or a rewrite failed. |
| 15 | `drop-nat-exhausted` | egress | No free NAT port after 32 tries. |
| 16 | `drop-mcast` | either | Multicast or broadcast toward a container, or IPv6 multicast from one. |
| 17 | `drop-icc` | egress | Container to container on an `--icc=false` network. |
| 18 | `drop-spoof-mac` | egress | L2: the source MAC isn't the container's. |

Directions are seen from the container: **egress** is what it sends,
**ingress** is what it receives.

## Maps

Pinned maps are in `maps/` and are shared by all containers. They survive
netker exiting and are kept across upgrades unless their layout changes.

### netker_endpoints / netker_endpoints6

`HASH`, 65536 entries. The key is the container's address (`__be32`, or
16 bytes for IPv6).

```c
struct endpoint {
	__u32 ifindex;      /* primary, host netns */
	__u32 peer_ifindex; /* container's eth device, container netns */
	__u32 netid;        /* crc32(network name) */
	__u32 flags;        /* EP_F_INTERNAL 0x1, EP_F_NO_ICC 0x2, EP_F_L2 0x4 */
	__u8 mac[6];        /* primary's MAC (zero in L3 mode) */
	__u8 peer_mac[6];   /* container's MAC (zero in L3 mode) */
};
```

### netker_ports / netker_ports6

`HASH`, 16384 entries.

```c
struct port_key {          /* port6_key: __u8 addr[16] */
	__be32 addr;           /* host address, 0 = all of the host's addresses */
	__be16 port;
	__u8 proto;            /* IPPROTO_TCP / IPPROTO_UDP */
	__u8 pad;
};
struct port_val {
	__be32 ctr_addr;
	__be16 ctr_port;
	__u16 pad;
	__u32 ifindex;         /* the container's primary */
};
```

### netker_nat / netker_nat6

`LRU_HASH`, 262144 entries. Keys are flows as seen on the wire, plus a
direction:

```c
enum nat_dir {
	NAT_SNAT_OUT = 1,   /* container flow -> masqueraded address/port */
	NAT_SNAT_IN = 2,    /* reply to masqueraded address/port -> container */
	NAT_DNAT_REPLY = 3, /* container reply on a published port -> original dst */
};
struct nat_key {
	__be32 saddr, daddr;
	__be16 sport, dport;   /* ICMP echo: the identifier in both */
	__u8 proto, dir;
	__u16 pad;
};
struct nat_val {
	__be32 addr;
	__be16 port;
	__u16 pad;
	__u32 ifindex;         /* NAT_SNAT_IN: the container's primary */
	__u32 pad2;
};
```

### netker_metrics

`PERCPU_HASH`, 65536 entries. The key is
`{ __u32 ifindex; __u8 dir; __u8 reason; __u16 pad; }` and the value is
`{ __u64 packets; __u64 bytes; }`. `ifindex` is the container's primary,
or 0 when the packet matched no endpoint.

### netker_config

`ARRAY`, 1 entry, written by netker when it attaches the host hooks:
`{ __u64 host_netns_cookie; __u16 nat_port_min; __u16 nat_port_max; }`
(61000 and 65535).

### Tracing maps

| Map | Type | Content |
|---|---|---|
| `netker_events` | `PERF_EVENT_ARRAY` | `struct event_hdr { type, reason, dir, ifindex, len, cap_len, ts }`, followed by up to 128 bytes of the packet. `type` is 1 for a drop and 2 for a trace. |
| `netker_trace` | `ARRAY`, 1 | `{ __u64 until_ns; __u32 flags; }`. Non-drop events are sent while `bpf_ktime_get_ns() < until_ns`. Flag `0x1` limits them to `netker_trace_ifindex`. |
| `netker_trace_ifindex` | `HASH`, 64 | The primaries being traced. |

### Unpinned

`netker_scratch_fib` (`PERCPU_ARRAY`, 1) holds the 64-byte
`struct bpf_fib_lookup` outside the 512-byte stack. It holds no state.

## Inspecting with bpftool

```sh
bpftool link show                                   # all links, including netkit and tcx
bpftool net show                                    # tcx and netkit attachments per device
bpftool map dump pinned /sys/fs/bpf/netker/maps/netker_endpoints
bpftool map dump pinned /sys/fs/bpf/netker/maps/netker_ports
bpftool prog show pinned /sys/fs/bpf/netker/links/<cid>/<hostIf>-peer
```

`netker system datapath status --format json` decodes the same maps.
