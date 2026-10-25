# Development

## Source layout

```text
cmd/netker/             main package
internal/
  cli/                  cobra commands
  container/            records, lifecycle, connect, hooks, stats, /etc/hosts
  network/              networks, attach, ports, nftables, rebuild
  datapath/             BPF loading, links, maps, upgrade, trace, hooks
    gen.go              go:generate for bpf2go and the example hook (run by make generate)
    netker_bpf_bpfel.*  generated from bpf/netker.c (committed)
    testdata/           compiled example hook for tests
  netkit/               netkit pairs and kernel probing
  ipam/ image/ oci/ netns/ idutil/ config/
bpf/
  netker.c              the datapath programs
  lib/                  common.h, maps.h, l4.h, nat.h, nat6.h
  include/netker_hook.h header for user hooks
  Makefile              make -C bpf checkpatch
examples/hooks/         example hook
hack/
  sandbox.sh            unprivileged sandbox
  e2e.sh                end-to-end CLI test
  vm-test.sh            privileged tests inside a VM with another kernel
.github/workflows/      CI and releases (see below)
```

## Building

```sh
make build             # bin/netker, CGO disabled, version from git describe
make generate          # after changing bpf/ or examples/hooks/
make check-generate    # fails if the committed objects don't match the C code
```

The generated `netker_bpf_bpfel.go` and `.o` files, and the example hook's
`testdata/drop_tcp_port.o`, are committed, as Cilium does: `go:embed`
needs them, and `go install` never runs `go generate`. So a plain
`go build` works without clang. Commit them together with the C change.

`make generate` runs `go generate` in a pinned Docker image (Go and Debian
trixie by digest, with clang-19, llvm-19 and libbpf-dev), so everyone
produces byte-identical objects. CI runs `make check-generate` and fails if
they are stale. Only Docker is needed on the host.

### BPF coding style

The C code follows the kernel coding style, which
[checkpatch](https://docs.kernel.org/dev-tools/checkpatch.html) enforces:

```sh
make -C bpf checkpatch                      # each commit of the branch, then uncommitted changes
make -C bpf checkpatch CHECKPATCH_OPTS=-a   # every file in bpf/
```

It uses Cilium's pinned `cilium-checkpatch` image with Cilium's options.
Commit subjects are checked too, so keep them to 75 characters.

### Verifier stack budget

The verifier limits a call chain to 512 bytes of stack, adding up the frames
of callers and callees. To stay under it:

- Keep large locals (NAT keys, IPv6 addresses) in `__attribute__((noinline))`
  BPF functions, not in the program's entry function.
- Use the per-CPU `netker_scratch_fib` for `struct bpf_fib_lookup`.
- `make test-ebpf` loads the programs for real. A budget overrun fails
  there with the verifier's "combined stack size" error.

## Tests

| Target | What | Needs |
|---|---|---|
| `make test` | unit tests (`go test ./...`) | nothing |
| `make test-integration` | real netkit devices in an unprivileged user+net namespace (legacy datapath) | unprivileged user namespaces |
| `make e2e` | `hack/e2e.sh` through the CLI, in the sandbox (legacy) | unprivileged user namespaces |
| `make test-ebpf` | the `internal/network` tests as root in a privileged Docker container: the eBPF datapath, NAT, ports, tracing, hooks, upgrades | Docker |
| `make e2e-root` | `hack/e2e.sh` as root in privileged Alpine (eBPF), including internet access (`E2E_INTERNET=1`) | Docker |
| `make e2e-ubuntu` | the same with Ubuntu 24.04's older crun and iproute2, as on CI | Docker |
| `make lint` | golangci-lint (see `.golangci.yml`), `go mod tidy -diff`, shellcheck on `hack/` | golangci-lint v2 built with the `go.mod` Go version, Docker |
| `make fmt`, `make vet` | gofmt, go vet | |
| `hack/vm-test.sh` | system check, network tests and e2e (eBPF) inside a VM, against its kernel | a [little-vm-helper](https://github.com/cilium/little-vm-helper) VM with the repo at `/host` and static `bin/netker` and `bin/network.test` |

```mermaid
flowchart LR
    unit["make test<br/>no privileges"] --> integ["make test-integration<br/>user+net ns, legacy"]
    integ --> e2e["make e2e<br/>sandbox, legacy"]
    e2e --> ebpf["make test-ebpf<br/>privileged Docker, eBPF"]
    ebpf --> root["make e2e-root / e2e-ubuntu<br/>privileged Docker, eBPF"]
```

Notes:

- **eBPF tests skip only outside the initial user namespace.** As real root,
  a program that fails to load fails the test instead of skipping it, so
  verifier regressions show up.
- `test-ebpf` runs with `-test.timeout 10m`, so a hung trace or perf reader
  fails the run rather than blocking it.
- The privileged containers mount their own bpffs and get a
  `CGROUP_DELEGATE` step. It moves every process into a child cgroup, so the
  memory and io controllers can be enabled for containers (cgroup v2's "no
  internal processes" rule) and `stats` can be tested.
- A fresh `unshare --net` has `lo` down. The tests and `e2e.sh` bring it up,
  because the host's connections to its own addresses go over `lo`.

## The sandbox

`hack/sandbox.sh` builds netker and runs a shell, or the given command,
under `unshare --map-auto --map-root-user --mount --net`. State goes to
`.sandbox/` in the repo, and the cgroup manager is disabled. The sandbox's
network namespace plays the host, so there is no internet: pull images
before entering.

```sh
hack/sandbox.sh pull alpine
hack/sandbox.sh                                  # interactive
hack/sandbox.sh -c 'netker run --rm alpine ip -d link'
```

## CI

Every workflow runs on pull requests and on pushes to `main`, on Ubuntu
24.04 runners. Actions are pinned by commit SHA.

| Workflow | Jobs | What it checks |
|---|---|---|
| `lint.yml` | Go, Generated BPF objects, Shell scripts, Workflows | golangci-lint and `go mod tidy -diff`; `make check-generate`; shellcheck on `hack/`; actionlint on the workflows |
| `test.yml` | Unit tests, Build (amd64), Build (arm64) | `go test -race ./...`; `make build` and `go vet` for both architectures |
| `integration.yml` | Network tests (eBPF), End-to-end (ebpf), End-to-end (legacy) | the network tests as root in `unshare --net --mount`; `hack/e2e.sh` with the datapath forced, so a datapath that fails to load fails the run |
| `checkpatch.yml` | checkpatch | `make -C bpf checkpatch` on each commit of the PR |
| `bpf.yml` | Kernel 6.6, 6.12, 6.18, bpf-next | `hack/vm-test.sh` in little-vm-helper VMs (see below) |

### Kernels

`bpf.yml` boots each kernel in a [little-vm-helper](https://github.com/cilium/little-vm-helper)
VM with the `kind` images Cilium uses for its own datapath tests, and runs
`hack/vm-test.sh` there:

- **6.6** has no netkit: `system check` must refuse it.
- **6.12**, the oldest LTS with netkit, and **6.18**: system check, the
  network tests (so every program goes through that kernel's verifier) and
  the eBPF end-to-end test.
- **bpf-next**: the same, as an early warning. It doesn't block a PR.

The kernel images are pinned, so there is no scheduled run: a PR that bumps
an image tag tests the new kernel. The kernels are minimal and have no
nftables `ip`/`ip6` families, so the legacy datapath's tests skip there;
`integration.yml` covers them on the runner's kernel.

A PR that doesn't touch the datapath (`bpf/`, Go code, `examples/`, the
test scripts, `go.mod`, the Makefile or `bpf.yml`) skips the VM steps,
and the kernel jobs pass without running them. The jobs still report
under their own names, so they can be required checks.

The VM logs, `dmesg` and the console are uploaded as `vm-logs-<kernel>`.

## Releases

Pushing a tag `vX.Y.Z`, or `vX.Y.Z-rc.N` for a pre-release, runs
`release.yml`. It checks that the tag is well formed and points at a
commit on `main`, runs `make check-generate`, builds netker for amd64 and
arm64 with the tag as its version, and publishes a GitHub release with
the binaries, `SHA256SUMS`, generated notes and build provenance
attestations. See [Installing netker](install.md#from-a-release) for how
users verify them.

## Conventions

- Commit subjects are prefixed with the area: `bpf:`, `net:`, `netker:`,
  `stats:`, `tests:`, `ci:`. Keep them to 75 characters; checkpatch
  rejects longer ones.
- netker is netkit-only. There is no veth fallback: missing kernel support is
  a `system check` failure, not a mode.
- Container records are the source of truth. Anything in the kernel
  (devices, links, map entries) must be reconstructible from them by
  `system datapath upgrade` or removable by `system gc`.
