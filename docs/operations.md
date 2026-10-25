# Operations

This page covers running netker over time: upgrading, adapting to host
network changes, cleaning up, and troubleshooting.

## Upgrading the datapath

The datapath outlives the CLI. Maps and links are pinned under
`/sys/fs/bpf/netker`, and running containers keep using the programs of the
netker version that attached them. After installing a new netker binary,
run:

```sh
sudo netker system datapath upgrade
```

```text
updated 14 link(s)
```

This moves every container, and the host hooks, onto the new binary's
programs **without restarting anything**. Each BPF link is updated in place
(`BPF_LINK_UPDATE`), so there is no moment without a program. With the
peer's `blackhole` policy, even a brief gap would drop packets rather than
let them through unchecked.

### When a map layout changes

A new version may change the layout of a map (key or value size, max
entries, type). The new programs can't use the old maps, so netker:

1. **Refuses to start new eBPF containers** with an error naming the maps.
   `auto` mode does **not** fall back to legacy here, because new
   containers would silently end up on a different datapath than the
   running ones. `system check` shows the same error.
2. On `system datapath upgrade`, rebuilds those maps. This follows the
   approach Cilium uses for its own pinned maps:

```mermaid
sequenceDiagram
    participant U as datapath upgrade
    participant B as bpffs
    participant K as kernel
    U->>B: compare every pinned map with the new specs
    U->>K: create incompatible maps again, unpinned
    U->>K: load programs (compatible maps reused from pins)
    U->>K: refill endpoints and ports from container records
    U->>K: attach host hooks
    U->>K: update every link to the new programs
    U->>B: replace the old pins with the new maps (last)
    U-->>U: "rebuilt map X (reason)", "restored N endpoint(s)"
```

```text
rebuilt map netker_endpoints (<what differs, as reported by the kernel library>)
restored 6 endpoint(s) from the container records; NAT flows through rebuilt maps were reset
updated 14 link(s)
```

- Compatible maps keep their contents.
- Rebuilt maps are refilled from the container records, which are the source
  of truth. Endpoints and published ports come back. NAT state can't be
  rebuilt, so connections through a rebuilt NAT map reset once.
- The old pins are replaced **only after** every link points to the new
  programs. If the upgrade fails before that, nothing changed, and running
  it again is always safe.

### Missing links

`upgrade` also repairs links that are gone, for example after someone
deleted pins under `/sys/fs/bpf/netker` or bpffs was remounted. If an
interface lost its `peer` or `primary` link, netker attaches its programs
to it again. The interface's user hooks are attached again too, from
netker's copy of each hook object, in their recorded position:

```text
updated 12 link(s)
attached netker's programs again to eth0 of container 1f3c9a2b7d40: its links were missing
attached 2 hook link(s) again
```

Until then, an interface without its peer link drops everything (the
peer's `blackhole` policy), so a missing link fails closed.

## After a host network change

The uplink hooks are attached to the Ethernet devices that routes in the
main table point to. netker checks this whenever a container is attached
or a port is published. If you add a NIC, connect to Wi-Fi or bring up a VPN
with its own device while containers are running, don't wait for the next
container:

```sh
sudo netker system datapath sync
```

`sync` attaches `nk_from_world` to new uplinks, and also checks the other
host hooks and the datapath config. To pin the choice instead, set `NETKER_UPLINKS=eth0,wlan0` for
every netker command.

## Detaching the host hooks

```sh
sudo netker system datapath reset-host
```

This detaches `nk_from_world`, `nk_from_lo` and the cgroup `connect` hooks,
and restores `net.ipv4.conf.lo.accept_local`. Containers' own programs stay.
The next container start attaches the host hooks again. Use it to test
whether a problem comes from the host hooks, or before uninstalling.

## Garbage collection

If netker is killed in the middle of an operation, or the host crashes, it
can leave objects without a container record. To clean up:

```sh
sudo netker system gc
```

```text
removed 2 orphaned netkit devices
removed 4 orphaned container links and 1 hook link
removed 0 uplink hooks of devices that are gone
removed 2 stale endpoint entries and 3 published-port entries
```

Each line counts one kind of object:

| Line | What it removes |
|---|---|
| orphaned netkit devices | netkit primaries whose `netker-<id>-<n>` altname names an unknown container |
| orphaned container links | netker's pinned `peer` and `primary` links of unknown containers |
| hook links | user hook links of unknown containers |
| uplink hooks of devices that are gone | `nk_from_world` links on uplinks that disappeared (`defunct`) |
| stale endpoint entries | endpoint map entries (IPv4 and IPv6) whose primary device no longer exists |
| published-port entries | published ports whose container address is no longer an endpoint |

When the eBPF datapath isn't available (no pinned maps, or not enough
privileges to open them), only the first line is printed, followed by
`eBPF datapath not available, skipped: <why>`.

It doesn't touch the devices or links of containers that still have a
record.

## Uninstalling

```sh
sudo netker rm -f $(sudo netker ps -aq)
sudo netker system datapath reset-host
sudo rm -rf /sys/fs/bpf/netker          # maps and remaining pins
sudo nft delete table ip netker  2>/dev/null
sudo nft delete table ip6 netker 2>/dev/null
sudo rm -rf /var/lib/netker /run/netker
```

## Troubleshooting

### `system check` results

| Line | Meaning and fix |
|---|---|
| `FAIL netkit L3 mode` | The kernel has no netkit (`CONFIG_NETKIT`, 6.7+). netker can't work without it; there is no veth fallback. |
| `FAIL netkit L2 mode` | The kernel's netkit doesn't support L2. Only `--netkit-mode l2` networks are affected. |
| `warn netkit scrub attributes` | An older kernel without `IFLA_NETKIT_SCRUB`. Marks set in a container aren't cleared on the way out. |
| `warn bpffs at /sys/fs/bpf` | `mount -t bpf bpf /sys/fs/bpf`. Without it, containers use the legacy datapath. |
| `warn eBPF datapath ... not loadable` | The programs couldn't be loaded, and `auto` uses legacy. As root, the detail usually shows a verifier or kernel feature error. |
| `FAIL eBPF datapath ... different layout` | Run `system datapath upgrade` (see above). |
| `warn NAT port range` | The host's `ip_local_port_range` overlaps the NAT ports 61000–65535. Narrow it: `sysctl net.ipv4.ip_local_port_range="32768 60999"`. |
| `warn nftables` | The eBPF datapath works without nftables, but what it hands to the host stack (fragments, other protocols, IPv6 extension headers) isn't masqueraded. Install `nftables`, or a kernel with `NF_TABLES`, its `ip`/`ip6` families, `NFT_MASQ` and `NFT_CT`. Without root, it can mean the check couldn't run. |
| `FAIL nftables` | Containers would use the legacy datapath, which needs nftables. Install it, or make the eBPF datapath load (see above). |
| `warn firewalld` | firewalld's forward policy can drop traffic that falls back to the host stack, and everything on the legacy datapath. |

### A container has no connectivity

1. `netker net trace --drops CONTAINER`, then retry. A drop reason usually
   says it all; see the [reasons](reference/bpf.md#reasons).
2. `netker system datapath status`: are the container's `peer` and
   `primary` links listed and `attached`? Without the peer link, the
   peer's `blackhole` policy drops everything. `system datapath upgrade`
   attaches missing links again (see [Missing links](#missing-links)).
3. Is the uplink hooked? Look for an `uplink-<dev>` host hook. If the
   container's traffic leaves through a device that isn't listed, run
   `system datapath sync`.
4. `netker inspect CONTAINER`: check `datapath`, the addresses and
   `netkit_devices`.

### A published port doesn't answer

- From outside: `net trace web` should show `dnat` on ingress and
  `rev-dnat` on egress. If nothing shows, the packet didn't arrive on a
  hooked uplink (check `sync`), or the container is on an `--internal`
  network.
- From the host via `127.0.0.1`: check that the `connect4` hook is
  attached. Unconnected UDP isn't redirected.
- On the legacy datapath, `127.0.0.1` isn't supported. Use the host's
  address.

### `Device or resource busy` when removing state

Something still holds a container's netns or rootfs mount, often a shell
whose working directory is inside it. Find it with
`fuser -vm /var/lib/netker/containers/<id>/bundle/rootfs`, then rerun
`netker rm -f`.

### Containers fall back to legacy unexpectedly

When run as root, `auto` prints a warning with the load error. Inside a user
namespace (rootless sandbox, some CI), loading BPF isn't possible, so
legacy is expected. Force a choice with `NETKER_DATAPATH=ebpf` to see the
error instead of a fallback.
