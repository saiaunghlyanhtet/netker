# Installing netker

netker is a single static binary. It embeds its BPF programs, so the host
needs no compiler, headers or libbpf.

## Kernel

netker needs Linux 6.7 or later with `CONFIG_NETKIT`. There is no veth
fallback. CI tests these kernels on every change to the datapath:

| Kernel | Tested |
|---|---|
| 6.6 | `system check` must refuse it (no netkit) |
| 6.12 (the oldest LTS with netkit) | system check, network tests, end-to-end test (eBPF) |
| 6.18 | the same |
| bpf-next | the same, as an early warning |
| the GitHub runner's (Ubuntu 24.04) | network tests (eBPF), end-to-end test on both datapaths |

On kernels between 6.7 and 6.12, netker may work but isn't tested.
`netker system check` reports what your kernel supports.

## Runtime dependencies

| Package | Needed for |
|---|---|
| `crun` (or `runc`, with `NETKER_RUNTIME=runc`) | starting container processes |
| `nftables` | the legacy datapath. On the eBPF datapath it's optional: without it, packets that BPF hands to the host stack (fragments, other protocols, IPv6 extension headers) aren't masqueraded. |
| `iproute2` | not used by netker, but handy to look at the devices |

Debian and Ubuntu:

```sh
sudo apt-get install crun nftables
```

Fedora:

```sh
sudo dnf install crun nftables
```

The host also needs cgroup v2, overlayfs and bpffs at `/sys/fs/bpf`. Most
distributions mount bpffs; if yours doesn't:

```sh
sudo mount -t bpf bpf /sys/fs/bpf
```

## From a release

Each release on [GitHub](https://github.com/saiaunghlyanhtet/netker/releases)
has binaries for amd64 and arm64, a `SHA256SUMS` file and build provenance
attestations. Pre-releases (`vX.Y.Z-rc.N`) are marked as such.

```sh
TAG=v0.1.0
ARCH=amd64   # or arm64
base=https://github.com/saiaunghlyanhtet/netker/releases/download/$TAG
curl -fLO "$base/netker-$TAG-linux-$ARCH"
curl -fLO "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
sudo install -m 0755 "netker-$TAG-linux-$ARCH" /usr/local/bin/netker
```

To check that a binary was built by netker's release workflow from the
tagged commit, verify its attestation with the GitHub CLI:

```sh
gh attestation verify "netker-$TAG-linux-$ARCH" --repo saiaunghlyanhtet/netker
```

## With go install

```sh
CGO_ENABLED=0 go install github.com/saiaunghlyanhtet/netker/cmd/netker@latest
sudo install -m 0755 "$(go env GOPATH)/bin/netker" /usr/local/bin/netker
```

The BPF objects are committed, so this needs only Go (the version in
`go.mod`). `netker version` prints the module version, such as `v0.1.0`.

## From source

```sh
git clone https://github.com/saiaunghlyanhtet/netker
cd netker
make build                  # bin/netker, versioned with git describe
sudo install -m 0755 bin/netker /usr/local/bin/netker
```

Changing the BPF code needs `make generate` as well; see
[Development](development.md#building).

## Check the host

```sh
sudo netker system check
```

Fix every `FAIL` line. A `warn` line leaves netker usable with a
limitation; see [Troubleshooting](operations.md#troubleshooting).
Then continue with [Getting started](getting-started.md#your-first-container).

## Upgrading

Install the new binary over the old one, then move the running containers
onto its programs:

```sh
sudo netker system datapath upgrade
```

Running containers keep working in between: they still use the programs of
the version that started them. See
[Upgrading the datapath](operations.md#upgrading-the-datapath).

## Uninstalling

See [Uninstalling](operations.md#uninstalling).
