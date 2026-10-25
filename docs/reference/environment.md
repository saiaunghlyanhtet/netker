# Environment variables and files

## Environment variables

Each netker command reads these. Set them the same way for every command
that works on the same state (`sudo -E` or `sudo VAR=... netker ...`).

| Variable | Default | Effect |
|---|---|---|
| `NETKER_ROOT` | `/var/lib/netker` | Persistent state: images, containers, networks, IPAM. |
| `NETKER_RUN` | `/run/netker` | Runtime state: netns mounts, OCI runtime state, saved sysctls. |
| `NETKER_BPFFS` | `/sys/fs/bpf/netker` | Where maps and links are pinned. It must be on a bpffs mount. |
| `NETKER_DATAPATH` | `auto` | `auto`, `ebpf` or `legacy`. See [Datapath modes](../concepts/datapath.md#datapath-modes). |
| `NETKER_RUNTIME` | `crun` | OCI runtime binary, such as `runc` or a full path. |
| `NETKER_CGROUP_MANAGER` | unset | Passed to the runtime as `--cgroup-manager`. The sandbox uses `disabled`. |
| `NETKER_UPLINKS` | auto-detected | Comma-separated uplink devices for `nk_from_world`. By default, every Ethernet device that a main-table IPv4 route points to (not netkit, not loopback). |
| `NETKER_CGROUP_ROOT` | `/sys/fs/cgroup` | The cgroup the `connect4`/`connect6` hooks are attached to. |

Setting `NETKER_ROOT`, `NETKER_RUN` and `NETKER_BPFFS` to other paths gives
you a separate netker instance. Its networks must not overlap another
instance's, because both share the host's routing table and devices.

## Files netker reads and writes

| Path | Purpose |
|---|---|
| `$NETKER_ROOT/containers/<id>/container.json` | Container record: the source of truth for endpoints, ports and hooks. |
| `$NETKER_ROOT/containers/<id>/bundle/` | OCI bundle: `config.json` and the overlay `rootfs/`. |
| `$NETKER_ROOT/containers/<id>/hooks/<name>.o` | Copies of hook objects. |
| `$NETKER_ROOT/containers/<id>/container.log` | Output of detached containers. |
| `$NETKER_ROOT/networks/<name>.json` | Network definitions. |
| `$NETKER_ROOT/ipam/<name>.json`, `<name>@v6.json` | Allocated addresses, with a `.lock` file next to each. |
| `$NETKER_ROOT/images/` | Image index and unpacked images. |
| `$NETKER_ROOT/containers.lock` | Serializes create, remove, connect and the like. |
| `$NETKER_RUN/netns/<id>` | Bind mount of the container's network namespace. |
| `$NETKER_RUN/runtime/` | The OCI runtime's `--root`. |
| `$NETKER_RUN/lo-accept-local.orig` | The value of `net.ipv4.conf.lo.accept_local` before netker changed it. |
| `$NETKER_BPFFS/maps/` | Pinned maps. |
| `$NETKER_BPFFS/links/<id>/` | Links of netker's programs on a container's devices. |
| `$NETKER_BPFFS/hooks/<id>/` | Links of user hooks. |
| `$NETKER_BPFFS/host/` | Links on uplinks, `lo` and the root cgroup. |

Inside each container, netker writes `/etc/hostname`, `/etc/hosts` and
`/etc/resolv.conf`.

## Kernel settings netker changes

| Setting | When | Why |
|---|---|---|
| `net.ipv4.ip_forward=1` | first attachment | routing between primaries and uplinks (legacy, and fallbacks to the stack) |
| `net.ipv4.conf.<primary>.rp_filter=0` | each primary | the gateway address is shared by all primaries |
| `net.ipv4.conf.lo.accept_local=1` | eBPF host hooks | replies to the host's own connections are injected into `lo` (restored by `reset-host`) |
| `net.ipv6.conf.all.forwarding=1` | first IPv6 network attachment | IPv6 forwarding |
| `net.ipv6.conf.<if>.accept_ra=2` | interfaces with `accept_ra=1`, before enabling IPv6 forwarding | keeps the host's own SLAAC addresses and default route |

## nftables

The legacy datapath, and the host-stack fallback of the eBPF one, use the
tables `ip netker` and `ip6 netker`. The eBPF datapath installs them only
if nftables is usable, and warns once otherwise. Every rule carries a comment that names
its owner (`netker:net:<network>` or `netker:ctr:<id>`), so netker deletes
only its own rules. The chains are `postrouting` (masquerade), `prerouting`
and `output` (published-port DNAT, IPv4) and `forward` (`--internal`,
`--icc=false`).
