# netker

Docker-compatible containers networked with Linux **netkit** devices
(`drivers/net/netkit.c`) instead of veth pairs and a bridge.

Each container gets a netkit pair. The primary device stays in the host,
and the peer becomes the container's `eth0`. BPF programs attached to the
pair (the approach Cilium uses for pods) decide what the container may send
and forward traffic between containers without the host stack.

> Without the privileges to load BPF, netker falls back to the "legacy"
> datapath (same devices, host stack forwarding). Force either one with
> `NETKER_DATAPATH=ebpf|legacy`.

## Quick start

netker needs Linux 6.7+ with `CONFIG_NETKIT`, `crun` and root. See
[Installing netker](docs/install.md) for release binaries, the tested
kernels and the other requirements.

```sh
make build
sudo bin/netker system check

sudo bin/netker run -d --name web -p 8080:80 nginx
sudo bin/netker exec web ip -d link show eth0     # a netkit peer
sudo bin/netker net trace web                     # its packets and verdicts (Ctrl-C to stop)
sudo bin/netker rm -f web
```

Without root, `hack/sandbox.sh` runs netker in its own user, mount and
network namespaces, on the legacy datapath.

## Documentation

- [Installing netker](docs/install.md) and [Getting started](docs/getting-started.md)
- Concepts: [architecture](docs/concepts/architecture.md),
  [datapath](docs/concepts/datapath.md), [networking](docs/concepts/networking.md),
  [NAT and published ports](docs/concepts/nat-and-ports.md),
  [security model](docs/concepts/security.md)
- Tasks: [observability](docs/observability.md), [BPF hooks](docs/hooks.md),
  [operations](docs/operations.md) (upgrades, cleanup, troubleshooting)
- Reference: [commands](docs/reference/cli.md), [BPF programs and maps](docs/reference/bpf.md),
  [environment](docs/reference/environment.md)
- [Known gaps](docs/limitations.md)
- [Development](docs/development.md): building, tests, CI and releases

## License

GPL-2.0, see [LICENSE](LICENSE).
