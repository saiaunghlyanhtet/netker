# Architecture

netker is a single binary with no daemon. Each command reads and updates
state on disk and in the kernel, and then exits. The kernel keeps networking
running between commands: netkit devices, routes, and BPF programs pinned in
bpffs.

## Components

```mermaid
flowchart TB
    subgraph user["netker CLI (one process per command)"]
        cli["internal/cli<br/>cobra commands"]
        ctr["internal/container<br/>lifecycle, hooks, stats, /etc/hosts"]
        net["internal/network<br/>networks, attach, ports, nftables"]
        dp["internal/datapath<br/>load, attach, maps, upgrade, trace"]
        nk["internal/netkit<br/>pairs, probe"]
        ipam["internal/ipam<br/>file-backed address pools"]
        img["internal/image<br/>registry pull, layers"]
        oci["internal/oci<br/>crun / runc wrapper"]
        cli --> ctr --> net --> dp
        net --> nk
        net --> ipam
        ctr --> img
        ctr --> oci
    end

    subgraph disk["State on disk"]
        lib["/var/lib/netker<br/>images, containers, networks, ipam"]
        run["/run/netker<br/>netns mounts, runtime state"]
        bpffs["/sys/fs/bpf/netker<br/>pinned maps and links"]
    end

    subgraph kernel["Kernel"]
        devs["netkit pairs"]
        progs["BPF programs<br/>netkit, tcx, cgroup"]
        maps["BPF maps"]
        nft["nftables<br/>(legacy datapath)"]
    end

    ctr -.-> lib
    ctr -.-> run
    dp -.-> bpffs
    nk --> devs
    dp --> progs
    dp --> maps
    net --> nft
    oci --> runtime["crun / runc"] --> proc["container processes"]
```

| Package | Responsibility |
|---|---|
| `internal/cli` | Commands and flags, output formatting. |
| `internal/container` | Container records, `create`/`start`/`stop`/`rm`, rootfs mounts, OCI specs, `/etc/hosts`, hooks, stats. |
| `internal/network` | Networks and their IP pools, attaching a container to a network (netkit pair, addresses, routes), published ports, legacy nftables rules, picking the datapath. |
| `internal/datapath` | Loading the BPF objects, attaching programs, maintaining the maps, upgrades, garbage collection, tracing, user hooks. |
| `internal/netkit` | Creating, describing and deleting netkit pairs; probing kernel support. |
| `internal/ipam` | Per-network address pools stored as JSON files under a lock. |
| `internal/image` | Pulling images from registries and unpacking layers. |
| `internal/oci` | Running `crun` or `runc`. |
| `internal/netns` | Creating and entering network namespaces. |
| `bpf/` | The datapath in C, compiled with `bpf2go` into `internal/datapath`. |

## Why there is no daemon

Docker needs `dockerd` for networking because its proxy and its embedded DNS
are user-space processes. netker has neither:

- Forwarding, NAT and published ports are BPF programs. They are pinned in
  bpffs, so they stay attached after netker exits.
- Container names resolve through `/etc/hosts` files, which netker rewrites
  when containers join or leave a network.
- The OCI runtime runs container processes on their own.

Two consequences:

- Commands coordinate through file locks (`containers.lock` and the IPAM
  pool locks), not through a server.
- The kernel objects outlive the binary. A newer netker finds programs from
  an older version still attached, which is why
  [`system datapath upgrade`](../operations.md#upgrading-the-datapath)
  exists.

## Where state lives

```text
/var/lib/netker/                      persistent (NETKER_ROOT)
├── images/
│   ├── index.json                    image references -> digests
│   └── sha256-<digest>/              image.json and the unpacked rootfs/
├── containers/
│   └── <id>/
│       ├── container.json            the container record
│       ├── bundle/                   OCI bundle: config.json, rootfs/ (overlay mount)
│       ├── upper/ work/              overlay upper and work dirs
│       ├── hooks/<name>.o            copies of user BPF hook objects
│       └── container.log             output of detached containers
├── networks/<name>.json              network definitions
├── ipam/<name>.json                  allocated addresses per network (<name>@v6.json for IPv6)
└── containers.lock

/run/netker/                          runtime (NETKER_RUN), gone after reboot
├── netns/<id>                        network namespace bind mounts
├── runtime/                          OCI runtime state
└── lo-accept-local.orig              saved net.ipv4.conf.lo.accept_local

/sys/fs/bpf/netker/                   pinned BPF objects (NETKER_BPFFS)
├── maps/                             netker_endpoints, netker_nat, ... (see reference)
├── links/<id>/<hostIf>-peer          nk_from_container on the pair
├── links/<id>/<hostIf>-primary       nk_to_container on the pair
├── hooks/<id>/<hostIf>-<dir>-<name>  user hooks
└── host/
    ├── uplink-<ifname>               nk_from_world on each uplink (tcx ingress)
    ├── loopback                      nk_from_lo on lo (tcx ingress)
    ├── connect4                      nk_sock_connect4 on the root cgroup
    └── connect6                      nk_sock_connect6 on the root cgroup
```

The container record is the source of truth. The BPF maps can be rebuilt
from the records at any time, which is what an upgrade does when a map
layout changes.

A container's record includes its endpoints. Each endpoint is one interface
on one network:

```json
{
  "network": "netker",
  "ifname": "eth0",
  "host_if": "nk3f2a9c1b7d40",
  "ip": "10.87.0.2",
  "gateway": "10.87.0.1",
  "netkit_mode": "l3",
  "default_route": true,
  "datapath": "ebpf",
  "host_ifindex": 42
}
```

## What `netker run` does

```mermaid
sequenceDiagram
    autonumber
    actor U as user
    participant C as netker
    participant I as IPAM
    participant K as kernel
    participant D as datapath (BPF)
    participant R as crun

    U->>C: netker run -d -p 8080:80 nginx
    C->>C: pull image if missing, lock containers
    C->>C: write container.json, mount overlay rootfs
    C->>K: create netns /run/netker/netns/<id>
    loop for each network (eth0, eth1, ...)
        C->>I: allocate address (and IPv6)
        C->>K: create netkit pair, peer policy blackhole
        C->>K: move peer into netns, rename to ethN
        C->>K: gateway /32 on primary, /32 route to container
        C->>K: address, routes inside the container
        C->>D: load programs and maps (once), attach host hooks
        C->>D: endpoint into netker_endpoints
        C->>D: link nk_from_container (peer), nk_to_container (primary)
    end
    C->>D: published ports into netker_ports
    C->>C: attach --bpf-hook programs
    C->>C: write hostname, resolv.conf, hosts, OCI config.json
    C->>C: rewrite /etc/hosts of containers on the same networks
    C->>R: crun run --detach
    R-->>U: container ID
```

Some details:

- **Fail closed.** The peer is created with policy `blackhole`, so the
  container's packets are dropped until `nk_from_container` is attached. If
  the program is ever detached, its packets are dropped again rather than
  bypassing the datapath. The legacy datapath has no program, so it uses
  `forward`.
- **Device names.** The primary is called `nk` + 11 ID characters + the
  attachment index (for example `nk3f2a9c1b7d40`). It also gets the altname
  `netker-<id>-<index>`, which `system gc` uses to find orphaned devices.
- **Rollback.** If any step fails, everything created so far is torn down:
  the device, the map entries, the links, and the address.
- **The datapath is chosen per endpoint** when it's created, and recorded as
  `"datapath": "ebpf"` or `"legacy"`. See
  [Datapath modes](datapath.md#datapath-modes).

`netker rm` reverses this. It stops the container, removes links, map
entries, ports and devices, releases the addresses, unmounts the rootfs, and
rewrites the other containers' `/etc/hosts`.

## Datapath lifecycle

The BPF objects are loaded on demand. The first container on the eBPF
datapath loads the programs, pins the maps under `maps/`, and attaches the
host hooks (uplinks, `lo`, cgroup). Later commands load the same object,
reuse the pinned maps, and pin new links. Nothing is unloaded when the last
container goes:

- Maps and host hooks stay. They cost nothing without containers.
- `system datapath reset-host` detaches the host hooks.
- Removing `/sys/fs/bpf/netker` (with no containers running) removes
  everything.

```mermaid
stateDiagram-v2
    [*] --> Empty: fresh boot
    Empty --> Loaded: first eBPF container<br/>(pin maps, attach host hooks)
    Loaded --> Loaded: run / rm<br/>(pin and unpin links, map entries)
    Loaded --> Loaded: datapath upgrade<br/>(swap programs in place)
    Loaded --> HostDetached: datapath reset-host
    HostDetached --> Loaded: next container
```

## Compared with Docker

| | Docker | netker |
|---|---|---|
| Container interface | veth pair on a Linux bridge | netkit pair, no bridge |
| Forwarding between containers | bridge, then iptables | BPF redirect between netkit devices |
| Isolation between networks | iptables `DOCKER-ISOLATION` chains | network ID check in BPF |
| Masquerading | iptables `MASQUERADE` | BPF SNAT with its own NAT table |
| Published ports | iptables DNAT, plus `docker-proxy` | BPF DNAT on uplinks and `lo`, cgroup `connect` hook for `127.0.0.1` |
| Name resolution | embedded DNS server in `dockerd` | `/etc/hosts` |
| Daemon | `dockerd` + `containerd` | none |
