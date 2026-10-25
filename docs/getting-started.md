# Getting started

## Requirements

| Requirement | Why |
|---|---|
| Linux 6.7 or later with `CONFIG_NETKIT` | netkit devices. CI tests 6.12, 6.18 and bpf-next. L2 mode and the scrub attributes need newer kernels; `system check` reports what yours supports. |
| bpffs mounted at `/sys/fs/bpf` | the eBPF datapath pins its maps and links there |
| cgroup v2 | containers' cgroups, `netker stats` |
| overlayfs | container root filesystems |
| `crun` (or `runc`) | the OCI runtime that starts container processes |
| `nftables` | the legacy datapath's rules. Optional on the eBPF datapath, which uses it only to masquerade what BPF hands to the host stack. |
| root | everything except `system check` (see [Try it without root](#try-it-without-root)) |

[Installing netker](install.md) covers release binaries, `go install`,
the tested kernels and the packages to install. To build from this
checkout, you only need Go: the BPF objects are committed.

## Build and check the host

```sh
make build                    # produces bin/netker
sudo bin/netker system check
```

`system check` prints one line per requirement:

```text
[ok  ] kernel                     6.12.0
[ok  ] netkit L3 mode
[ok  ] netkit L2 mode
[ok  ] netkit scrub attributes
[ok  ] cgroup v2
[ok  ] overlayfs
[ok  ] bpffs at /sys/fs/bpf
[ok  ] eBPF datapath
[ok  ] NAT port range
[ok  ] nftables
[ok  ] crun                       /usr/bin/crun
[ok  ] running as root
```

`FAIL` lines must be fixed. `warn` lines leave netker usable with a
limitation; for example, without bpffs containers use the legacy datapath. See
[Troubleshooting](operations.md#troubleshooting).

The examples below use `netker` for `sudo bin/netker`.

## Your first container

```sh
netker run --rm alpine echo hello      # pulls alpine on first use
netker run -it --rm alpine sh          # interactive shell
```

Inside the container, `eth0` is the container side of a netkit pair:

```sh
netker run --rm alpine ip -d link show eth0
```

The details include `netkit`, `mode l3`, `type peer` and `policy blackhole`.
(Older iproute2 versions print only `netkit`. `netker inspect` reads the
same details from netlink and lists them under `netkit_devices`, where the
peer shows `"peer_policy": "drop"`.) The peer's policy is
`blackhole`. With the eBPF datapath, the container can't
send anything until netker's program is attached, and it can't send anything
if that program is ever removed. On the host you can see the other side of
the pair, the primary:

```sh
ip -d link show type netkit
```

## A background service with a published port

```sh
netker run -d --name web -p 8080:80 nginx
netker ps
netker port web               # 80/tcp -> 0.0.0.0:8080
curl http://127.0.0.1:8080/   # from the host
netker logs web
netker exec web nginx -v
```

From another container, reach it by name. netker writes container names into
`/etc/hosts`:

```sh
netker run --rm alpine wget -qO- http://web/
```

## Your own networks

```sh
netker network create --subnet 10.99.0.0/24 lab
netker run -d --name db --network lab alpine sleep infinity
netker network connect lab web       # web gets eth1 on lab
netker exec web ping -c1 db
netker network disconnect lab web
```

Containers on different networks can't reach each other. Other network
options:

```sh
netker network create --subnet 10.98.0.0/24 --icc=false isolated     # no container-to-container traffic
netker network create --subnet 10.97.0.0/24 --internal backend        # no traffic to the outside
netker network create --subnet 10.96.0.0/24 --netkit-mode l2 lab2     # Ethernet with ARP
netker network create --subnet 10.95.0.0/24 --subnet fd00:95::/64 dual   # dual-stack
```

See [Networking](concepts/networking.md).

## Watch the datapath

```sh
netker net trace --drops       # every packet the datapath drops, and why
netker net trace web           # every verdict for web's packets
netker stats                   # live CPU, memory, network, drops, I/O
netker stats --net web         # per interface, with drops by reason
```

See [Observability](observability.md).

## Clean up

```sh
netker rm -f web db
netker network rm lab isolated backend lab2 dual
netker rmi nginx alpine
```

After a crash, `netker system gc` removes netkit devices, BPF links, hook
links and map entries that no container owns any more.

## Try it without root

`hack/sandbox.sh` runs netker in new user, mount and network namespaces.
There, netker can create netkit devices, overlay mounts and nftables rules
without root. It can't load BPF programs, though, so containers use the
legacy datapath. The sandbox has no uplink, so pull images first:

```sh
hack/sandbox.sh pull alpine
hack/sandbox.sh              # a shell with netker on PATH
netker run --rm alpine ip -d link show eth0
```

## Next

- [Architecture](concepts/architecture.md) explains what happened when you
  ran these commands.
- [Command reference](reference/cli.md) lists every flag.
