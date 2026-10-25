# Observability

netker has three ways to see what the datapath does:

| Command | Answers |
|---|---|
| `netker net trace` | What happens to each packet right now, and why it was dropped. |
| `netker stats` | How much each container uses: CPU, memory, network, drops, I/O. |
| `netker system datapath status` | What is attached and loaded: links, map entries, counters. |

`net trace` and the drop counters need the eBPF datapath. On the legacy
datapath, `stats` shows device counters only.

## net trace

```text
netker net trace [--drops] [--ip ADDR] [--count N] [--format table|json] [CONTAINER...]
```

```sh
netker net trace --drops              # every drop, all containers
netker net trace web                  # every verdict for web
netker net trace --ip 10.87.0.3       # packets from or to one address
netker net trace --count 20 --format json web | jq .
```

Sample output:

```text
tracing every verdict (Ctrl-C to stop)
14:02:11.481230  TRACE  forward-local    egress   client/eth0       tcp 10.87.0.2:43512 -> 10.87.0.3:80  74B
14:02:11.481262  TRACE  deliver          ingress  web/eth0          tcp 10.87.0.2:43512 -> 10.87.0.3:80  74B
14:02:12.103877  TRACE  snat             egress   web/eth0          udp 10.87.0.3:51000 -> 1.1.1.1:53  72B
14:02:12.118412  TRACE  rev-snat         ingress  web/eth0          udp 1.1.1.1:53 -> 192.0.2.10:61822  88B
14:02:15.900010  DROP   drop-policy      egress   client/eth0       icmp 10.87.0.2 -> 10.99.0.3  98B
```

The columns are: time, `TRACE` or `DROP`, the [reason](reference/bpf.md#reasons),
the direction from the container's point of view, the device as
`container/ethN`, the flow as the datapath saw it **before** translation,
and the packet length.

### How it works

```mermaid
sequenceDiagram
    participant T as netker net trace
    participant L as netker_trace (lease)
    participant F as netker_trace_ifindex
    participant B as BPF programs
    participant E as netker_events (perf)
    T->>F: add the containers' primaries (if any were named)
    loop every second
        T->>L: until = now + ~3s
    end
    B->>B: verdict
    alt drop
        B->>E: event + first 128 bytes
    else other verdict, lease valid, device matches
        B->>E: event + first 128 bytes
    end
    E-->>T: perf ring buffer per CPU
    T->>T: decode headers, filter, print
```

- **Drops are always sent.** With no reader, the perf output fails at once
  and costs close to nothing. `--drops` only reads.
- **Other verdicts are sent only while a tracer holds the lease.** The
  tracer renews it every second, and it expires about 3 seconds after the
  last renewal. A tracer that is killed switches tracing off on its own.
- **Container filter.** Named containers' primary ifindexes go into
  `netker_trace_ifindex`, so other containers don't emit events at all (at
  most 64 devices). Because a drop can be reported before the packet's
  device is known, drops are also matched by the containers' addresses on
  the Go side.
- Every event carries the first 128 bytes of the packet. netker decodes
  Ethernet, IPv4/IPv6, TCP/UDP/ICMP and ARP from them.
- If the kernel ran out of buffer, a line reports the lost events.

### Typical questions

| Question | Try |
|---|---|
| Why can't `a` reach `b`? | `netker net trace --drops a b`, then ping. `drop-policy` means different networks, `drop-icc` means `--icc=false`. |
| Does my published port work? | `netker net trace web`, then connect. Expect `dnat` (ingress) and `rev-dnat` (egress). |
| Are packets leaving the host? | Look for `snat` on egress and `rev-snat` for the replies. `pass-stack` means the host stack took over. |
| Is something spoofing? | `netker net trace --drops`, and look for `drop-spoof` / `drop-spoof-mac`. |

## stats

```text
netker stats [--no-stream] [--net] [--format table|json] [CONTAINER...]
```

Without arguments, `stats` shows all running containers and refreshes every
2 seconds until interrupted. `--no-stream` prints one sample.

```text
CONTAINER ID   NAME   CPU %   MEM USAGE / LIMIT    MEM %   NET I/O           DROPS   BLOCK I/O        PIDS
1f3c9a2b7d40   web    0.12%   6.1MiB / 15.5GiB     0.04%   1.2MB / 3.4MB     2       0B / 4.1kB       9
8a71c2d4e5f6   db     0.00%   1.2MiB / 15.5GiB     0.01%   2.0kB / 1.1kB     0       0B / 0B          1
```

| Column | Source |
|---|---|
| CPU %, MEM, BLOCK I/O, PIDS | The container's cgroup (cgroup v2), found through `/proc/<pid>/cgroup`: `cpu.stat`, `memory.current`/`memory.max` (host memory when unlimited), `io.stat`, `pids.current`. Shown as `-` when a controller isn't enabled. |
| NET I/O | The counters of the container's netkit peers, summed over its interfaces. |
| DROPS | The datapath's drop counters for the container's endpoints (eBPF), or the device's dropped packets (legacy). |

`--net` shows one row per interface, with drops by reason:

```text
NAME   IFACE   NETWORK   DATAPATH   RX                  TX                  DROPS
web    eth0    netker    ebpf       3.4MB (2810 pkts)   1.2MB (2011 pkts)   drop-icc=2
web    eth1    lab       ebpf       2.0kB (21 pkts)     1.1kB (12 pkts)     0
```

`--format json` prints one JSON array per sample with the raw numbers.

## system datapath status

```text
netker system datapath status [--format table|json]
```

This shows everything the eBPF datapath has in the kernel:

```text
HOST HOOK     DEVICE          PROGRAM ID   STATE
uplink-eth0   eth0            812          attached
loopback      lo              813          attached
connect4      (root cgroup)   814          attached
connect6      (root cgroup)   815          attached

CONTAINER      SIDE      IFINDEX   PROGRAM ID   STATE
1f3c9a2b7d40   peer      42        816          attached
1f3c9a2b7d40   primary   42        817          attached

ENDPOINT IP   PRIMARY IFINDEX   PEER IFINDEX   NETID
10.87.0.3     42                2              6f0e3d1a

PUBLISHED          CONTAINER
0.0.0.0:8080/tcp   10.87.0.3:80

NAT entries: 14

IFINDEX   DIRECTION   REASON          PACKETS   BYTES
42        egress      forward-local   120       9800
42        ingress     deliver         118       9644
42        ingress     dnat            12        880
```

A link whose device has gone (for example after a crash) is shown as
`defunct`. `netker system gc` removes those.

## Other places to look

- `netker inspect CONTAINER`: the record, including endpoints, ports and
  hooks, plus the live netkit settings of each pair (`netkit_devices`).
- `netker net hook ls`: hooks per interface, with their state.
- `bpftool net show`, `bpftool link show`, `bpftool map dump pinned
  /sys/fs/bpf/netker/maps/netker_endpoints`: the kernel's own view.
- `ip -d link show type netkit`: the primaries on the host.
