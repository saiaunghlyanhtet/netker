# Command reference

Every command needs root, except `system check`, `version` and `help`.
Commands that take a `CONTAINER` accept its name, its full ID, or a unique
ID prefix.

```text
netker
├── run / create / start / stop / restart / kill / rm
├── ps (ls) / inspect / logs / exec / port / stats
├── pull / images / rmi
├── network create / ls (list) / inspect / rm / connect / disconnect
├── net trace
├── net hook add / ls / rm
├── system check / gc
├── system datapath status / upgrade / sync / reset-host
├── version
└── completion bash|zsh|fish|powershell
```

- [Containers](#containers)
- [Images](#images)
- [netker network](#netker-network)
- [netker net](#netker-net)
- [netker system](#netker-system)
- [Other](#other)

## Containers

### netker run

Create and start a container. Without `-d`, it runs in the foreground with
the container's output on your terminal, and exits with the container's
exit code.

```text
netker run [OPTIONS] IMAGE [COMMAND] [ARG...]
```

| Flag | Description |
|---|---|
| `-d`, `--detach` | Run in the background and print the container ID. Output goes to `netker logs`. |
| `--name NAME` | Container name. The default is a generated `adjective_noun` name. |
| `-h`, `--hostname NAME` | Hostname. The default is the short ID. (Use `--help` for help.) |
| `--network NET` | `host`, `none`, or a network name. Repeat it to join several networks (`eth0`, `eth1`, ...). The default is `netker`. |
| `--ip ADDR` | IPv4 address on the first network. |
| `-p`, `--publish SPEC` | Publish a port: `[ip:]hostPort:containerPort[/tcp\|udp]`, with an IPv6 host address in brackets: `[::1]:8080:80`. Repeatable. |
| `--bpf-hook SPEC` | Attach a BPF hook: `egress\|ingress[:before\|:after]=OBJECT[#PROGRAM]`. Repeatable. See [hooks](../hooks.md). |
| `-e`, `--env KEY=VALUE` | Set an environment variable. Repeatable. |
| `--entrypoint CMD` | Override the image's ENTRYPOINT. As with Docker, the image's CMD is then dropped. |
| `-u`, `--user USER[:GROUP]` | User and group, by name or ID. |
| `-w`, `--workdir DIR` | Working directory. |
| `-i`, `--interactive` | Keep stdin open. |
| `-t`, `--tty` | Allocate a pseudo-TTY. |
| `--rm` | Remove the container when it exits. Foreground runs only; `--rm` with `-d` isn't supported yet. |

The image is pulled if it isn't present.

```sh
netker run -it --rm alpine sh
netker run -d --name web -p 8080:80 -p 8443:443 nginx
netker run -d --network frontend --network backend --name api myapi
netker run --rm --network none alpine ip link
netker run --rm --network host alpine ip addr
netker run -d --ip 10.87.0.50 --name fixed alpine sleep infinity
netker run -d --bpf-hook egress=drop_tcp_port.o --name sandboxed alpine sleep infinity
```

### netker create

Like `run`, but the container isn't started. It accepts the same flags
except `-d`. Start it with `netker start`.

```text
netker create [OPTIONS] IMAGE [COMMAND] [ARG...]
```

The network is set up at creation: the netkit pairs, addresses, ports and
hooks exist before the first start.

### netker start / stop / restart / kill

```text
netker start CONTAINER...
netker stop [-t SECONDS] CONTAINER...       # SIGTERM, then SIGKILL after -t (default 10)
netker restart [-t SECONDS] CONTAINER...
netker kill [-s SIGNAL] CONTAINER...        # default KILL
```

A stopped container keeps its network: devices, addresses, ports and
hooks. Only `rm` releases them.

### netker rm

```text
netker rm [-f] CONTAINER...
```

This removes the container and everything it holds: netkit pairs, BPF links
and map entries, published ports, hooks, addresses, rootfs, and its
`/etc/hosts` entries in other containers. `-f` kills a running container
first.

### netker ps

```text
netker ps [-a] [-q] [--format table|json]
```

| Flag | Description |
|---|---|
| `-a`, `--all` | Include stopped containers. |
| `-q`, `--quiet` | IDs only. |
| `--format` | `table` (default) or `json`. |

The table columns are `CONTAINER ID`, `IMAGE`, `COMMAND`, `CREATED`, `STATUS`,
`IP`, `PORTS` and `NAMES`.

### netker inspect

```text
netker inspect CONTAINER...
```

This prints a JSON array with the container record (endpoints, ports,
hooks, network namespace), its status, bundle and log paths, and
`netkit_devices`: mode, policies and scrub settings of each pair, read
from netlink.

### netker exec

```text
netker exec [-i] [-t] [-e KEY=VALUE]... [-w DIR] CONTAINER COMMAND [ARG...]
```

### netker logs

```text
netker logs [-f] CONTAINER
```

This shows the output of detached containers. `-f` follows it.

### netker port

```text
netker port CONTAINER
```

```text
80/tcp -> 0.0.0.0:8080
443/tcp -> 127.0.0.1:8443
```

### netker stats

```text
netker stats [--no-stream] [--net] [--format table|json] [CONTAINER...]
```

| Flag | Description |
|---|---|
| `--no-stream` | Print one sample and exit. Otherwise it refreshes every 2 s. |
| `--net` | One row per interface, with drops by reason. |
| `--format` | `table` or `json`. |

Without arguments, all running containers are shown. See
[Observability](../observability.md#stats).

## Images

```text
netker pull IMAGE               # e.g. alpine, nginx:1.27, ghcr.io/org/app:tag
netker images [-q]
netker rmi IMAGE...             # fails while a container uses it
```

## netker network

### network create

```text
netker network create [OPTIONS] NETWORK
```

| Flag | Description |
|---|---|
| `--subnet CIDR` | Required: one IPv4 subnet. Repeat it with an IPv6 subnet (/48 to /120) for dual-stack. Must not overlap another network. |
| `--gateway ADDR` | Gateway per family. The default is the first address of each subnet. |
| `--internal` | No traffic to or from outside the host. |
| `--icc=false` | No traffic between the network's containers. |
| `--netkit-mode l3\|l2` | netkit device mode. The default is `l3` (no ARP). IPv6 needs `l3`. |
| `--mtu N` | MTU of the network's netkit devices. The default is 1500. |

`host` and `none` are reserved names.

```sh
netker network create --subnet 10.99.0.0/24 lab
netker network create --subnet 10.97.0.0/24 --subnet fd00:97::/64 dual
netker network create --subnet 10.98.0.0/24 --gateway 10.98.0.254 --icc=false --internal vault
```

### network ls / inspect / rm

```text
netker network ls                 # alias: list
netker network inspect NETWORK... # JSON
netker network rm NETWORK...      # fails while containers are attached
```

`ls` columns: `NAME`, `SUBNET`, `GATEWAY`, `NETKIT MODE`, `INTERNAL` and
`ICC`. The default network `netker` can't be removed.

### network connect / disconnect

```text
netker network connect [--ip ADDR] NETWORK CONTAINER
netker network disconnect NETWORK CONTAINER
```

Both work on running containers. See
[Networking](../concepts/networking.md#connecting-and-disconnecting).

## netker net

### net trace

```text
netker net trace [OPTIONS] [CONTAINER...]
```

| Flag | Description |
|---|---|
| `--drops` | Only drops. They're always reported, so this adds no load. |
| `--ip ADDR` | Only packets from or to this address. |
| `--count N` | Exit after N events. 0 means run until interrupted. |
| `--format` | `table` or `json`. |

Without containers, all containers are traced. A named container must have
at least one eBPF endpoint. See [Observability](../observability.md#net-trace).

### net hook add

```text
netker net hook add [OPTIONS] CONTAINER egress|ingress OBJECT
```

| Flag | Description |
|---|---|
| `--after` | Run after netker's program. The default is before. |
| `--name NAME` | Hook name. The default is the object file's name without `.o`. |
| `--program NAME` | Program (function) or section to use when the object has several. |

### net hook ls / rm

```text
netker net hook ls [--format table|json] [CONTAINER...]
netker net hook rm CONTAINER HOOK...
```

See [BPF hooks](../hooks.md).

## netker system

### system check

```text
netker system check
```

This checks the kernel, netkit modes, scrub support, cgroup v2,
overlayfs, bpffs, whether the eBPF datapath loads, the NAT port range,
whether nftables is usable (a warning on the eBPF datapath, a failure on
the legacy one), the runtime, root, and firewalld. The exit status is non-zero if any
check fails. It's the only command that's useful without root.

### system gc

```text
netker system gc
```

This removes netkit devices, container links, hook links, uplink hooks of
devices that are gone, and endpoint and published-port map entries left
behind by crashes. It prints a count for each kind. See
[Operations](../operations.md#garbage-collection).

### system datapath

| Command | Description |
|---|---|
| `status [--format table\|json]` | Host hooks, container links, endpoints, published ports, NAT entry count, counters per reason. |
| `upgrade` | Move every link onto this binary's programs. Rebuild maps whose layout changed, then refill them from the container records. Attach container and hook links that are missing again. |
| `sync` | Attach to new uplinks and check the host hooks, for example after a network change. |
| `reset-host` | Detach the uplink, `lo` and cgroup hooks, and restore `lo` `accept_local`. The next container attaches them again. |

See [Operations](../operations.md#upgrading-the-datapath).

## Other

```text
netker version
netker completion bash > /etc/bash_completion.d/netker
netker help [COMMAND]
```

`version` prints the version set by `make build` (`git describe`), or,
for `go build` and `go install` builds, the module version Go recorded in
the binary.
