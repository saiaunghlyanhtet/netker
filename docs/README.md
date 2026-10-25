# netker documentation

netker runs Docker-compatible containers and connects them with Linux
**netkit** devices (`drivers/net/netkit.c`), the device Cilium uses for pods.
An eBPF datapath on those devices does the job of a bridge, iptables and
docker-proxy: it forwards, isolates, masquerades and publishes ports.

## Start here

- [Installing netker](install.md): tested kernels, dependencies, release
  binaries, `go install`, building from source, upgrading.
- [Getting started](getting-started.md): requirements, building, your first
  containers and networks.

## Concepts

- [Architecture](concepts/architecture.md): the components, where state
  lives, and what `netker run` does step by step.
- [Datapath](concepts/datapath.md): netkit devices, the BPF programs, and how
  each kind of packet travels.
- [Networking](concepts/networking.md): networks, addresses, multiple
  networks, names, `--internal`, `--icc=false`, L2 and L3 modes, IPv6.
- [NAT and published ports](concepts/nat-and-ports.md): masquerading,
  `-p`, hairpin and connections from the host.
- [Security model](concepts/security.md): what the datapath enforces and what
  it trusts.

## Tasks

- [Observability](observability.md): `net trace`, `stats`,
  `system datapath status`.
- [BPF hooks](hooks.md): attaching your own BPF programs to containers.
- [Operations](operations.md): upgrading the datapath, cleaning up,
  troubleshooting.

## Reference

- [Command reference](reference/cli.md): every command and flag.
- [BPF programs, maps and drop reasons](reference/bpf.md)
- [Environment variables and files](reference/environment.md)
- [Known gaps](limitations.md): what netker doesn't do yet.

## Contributing

- [Development](development.md): source layout, building the BPF code,
  tests, the sandbox, CI and releases.
