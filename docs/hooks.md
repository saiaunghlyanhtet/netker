# BPF hooks

A hook is your own BPF program running on a container's netkit device, in
the same chain as netker's program. Use one to filter, count or sample a
container's traffic without changing netker.

Hooks need the eBPF datapath, and they run as root. They are trusted code:
see [Security](concepts/security.md#user-hooks-are-trusted).

## Directions and positions

Directions are named from the container's point of view:

| Direction | netkit attach point | Sees |
|---|---|---|
| `egress` | `BPF_NETKIT_PEER` | everything the container sends, before netker forwards, NATs or drops it (or, with `--after`, what netker hands to the host stack) |
| `ingress` | `BPF_NETKIT_PRIMARY` | what is delivered to the container through its primary: from other local containers and from the host stack |

Packets that arrive from an uplink are moved straight into the container
with `bpf_redirect_peer`, so they **skip** ingress hooks. This covers
replies to the container's outbound connections and connections to its
published ports. To filter those, use an egress hook on the container's
replies, or filter on the host.

The position decides where the hook sits relative to netker's program in
the chain:

```mermaid
flowchart LR
    subgraph before["default: before"]
        direction LR
        h1["your hook"] -->|NETKIT_NEXT| n1["netker"] -->|"NEXT → pass"| o1["out"]
        h1 -->|NETKIT_DROP| d1["dropped"]
    end
    subgraph after["--after"]
        direction LR
        n2["netker"] -->|"NEXT (let through)"| h2["your hook"] -->|"NEXT / PASS"| o2["out"]
        n2 -->|"drop / redirect"| x2["never reaches the hook"]
        h2 -->|NETKIT_DROP| d2["dropped"]
    end
```

- **Before** (default): the hook sees every packet first. Return
  `NETKIT_NEXT` to hand the packet to netker, or `NETKIT_DROP`.
  `NETKIT_PASS` or `NETKIT_REDIRECT` end the chain there, **skipping
  netker's anti-spoofing, isolation and NAT**.
- **After** (`--after`): the hook only sees packets netker lets through to
  the stack (netker returns `NETKIT_NEXT` for those). Packets netker drops,
  or redirects to another container or an uplink, don't get there. In
  practice, on egress, an after-hook sees traffic to the host itself.

## Writing a hook

A hook is a `SCHED_CLS` program: `SEC("tc")`, or `SEC("netkit/peer")` /
`SEC("netkit/primary")`. netker sets the attach type itself. It gets a
`struct __sk_buff` that starts at the Ethernet header (in L3 mode, too).
The verdicts are in [bpf/include/netker_hook.h](../bpf/include/netker_hook.h):

```c
#define NETKIT_NEXT -1     /* continue with the next program; at the end: pass */
#define NETKIT_PASS 0      /* deliver now, skipping the rest of the chain */
#define NETKIT_DROP 2
#define NETKIT_REDIRECT 7  /* after bpf_redirect*() */
```

The example [examples/hooks/drop_tcp_port.c](../examples/hooks/drop_tcp_port.c)
drops TCP to port 80, over IPv4 and IPv6:

```c
SEC("tc")
int drop_tcp_port(struct __sk_buff *skb)
{
	/* parse Ethernet, IPv4/IPv6, TCP ... */
	return tcp->dest == bpf_htons(BLOCKED_PORT) ? NETKIT_DROP : NETKIT_NEXT;
}
```

Build it with clang:

```sh
clang -O2 -g -target bpf -I bpf/include -c examples/hooks/drop_tcp_port.c -o drop_tcp_port.o
```

If the object has several `SCHED_CLS` programs, choose one with `--program`
(a function or section name). Other program types in the object are
ignored.

## Managing hooks

### At creation

```sh
netker run -d --name web --bpf-hook egress=drop_tcp_port.o nginx
netker run -d --bpf-hook ingress:after=counter.o#count_in alpine sleep infinity
```

The format is `egress|ingress[:before|:after]=OBJECT[#PROGRAM]`. The flag
can be repeated. The hook is named after the object file.

### On a running container

```sh
netker net hook add web egress drop_tcp_port.o
netker net hook add --after --name http-count web ingress counter.o
netker net hook add --program count_tcp web egress multi.o
```

| Flag | Meaning |
|---|---|
| `--after` | after netker's program, instead of before |
| `--name` | the hook's name. The default is the object file name without `.o`. Names must be unique per container; letters, digits, `_ . -`, at most 64 characters. |
| `--program` | the program or section to use when the object has several |

### Listing

```sh
netker net hook ls
netker net hook ls web --format json
```

```text
CONTAINER   HOOK            DIRECTION   POSITION        IFACE   PROGRAM         PROGRAM ID   STATE
web         drop_tcp_port   egress      before netker   eth0    drop_tcp_port   931          attached
web         drop_tcp_port   egress      before netker   eth1    drop_tcp_port   934          attached
```

There is one row per interface: a hook is attached to **every** interface
of the container. The state is:

- `attached`: the link is pinned and live;
- `defunct`: the link is pinned, but its device is gone;
- `missing`: the hook is recorded, but nothing is pinned for this interface
  (for example, after bpffs was cleared). `system datapath upgrade`
  attaches it again from netker's copy of the object, and `net hook rm`
  removes it like any other hook.

### Removing

```sh
netker net hook rm web drop_tcp_port
```

This detaches the hook from all interfaces and forgets it. To add it again,
run `net hook add` with the object file. netker deletes its own copy on
removal.

## Lifecycle

```mermaid
flowchart TB
    add["net hook add / --bpf-hook"] --> copy["copy object to<br/>/var/lib/netker/containers/&lt;id&gt;/hooks/&lt;name&gt;.o"]
    copy --> attach["attach to every interface,<br/>anchored before/after netker's link"]
    attach --> pin["pin link at<br/>/sys/fs/bpf/netker/hooks/&lt;id&gt;/&lt;hostIf&gt;-&lt;dir&gt;-&lt;name&gt;"]
    pin --> rec["record in container.json"]
    rec --> conn["network connect: re-attached to the new interface from the copy"]
    rec --> up["datapath upgrade: netker's links are replaced, hooks stay where they are;<br/>missing hook links are attached again from the copy"]
    rec --> rm["net hook rm / rm container: links unpinned, copy deleted"]
```

- The object is **copied**, so changing or deleting the original doesn't
  affect the container. To deploy a new version, `rm` the hook and `add` it
  again.
- Hook links are pinned apart from netker's (`hooks/`, not `links/`).
  `system datapath upgrade` replaces netker's programs in place, so hooks
  anchored before or after them keep their position.
- Maps defined in a hook object are not pinned. Each interface's attachment
  gets its own copy, which lives as long as the link. Read them with
  `bpftool` by program ID.
- `system datapath upgrade` attaches hook links that went `missing` again,
  in their recorded position. See
  [Missing links](operations.md#missing-links).
- `system gc` removes hook pins of containers that no longer exist.

## Tips

- A hook before netker sees the container's packets **before** anti-spoofing.
  Don't trust the source address in an egress hook unless it runs
  `--after`.
- Check a hook's effect with `netker net trace`. Packets a hook drops never
  reach netker, so they don't show up as netker drop reasons. Count them in
  your own map, or watch for missing replies.
- `bpftool prog tracelog` shows `bpf_printk` output while you develop.
