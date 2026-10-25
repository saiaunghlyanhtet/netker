# Known gaps

What netker doesn't do yet, or does differently from Docker. The linked
pages have the details.

## eBPF datapath

- NAT state is an LRU map with no TCP state or timeouts. Idle flows are
  evicted only when it fills (256k entries). See
  [NAT and published ports](concepts/nat-and-ports.md).
- ICMP errors (for example, port unreachable) for masqueraded flows aren't
  translated back.
- Unconnected UDP to `127.0.0.1:<published port>` isn't redirected: there
  are no `sendmsg4`/`recvmsg4` hooks yet. Connected UDP and TCP are.
- It sets `net.ipv4.conf.lo.accept_local=1`. Replies to the host's
  connections to its own address on a published port are injected into
  `lo` without a route, and the kernel would otherwise drop their local
  source address. `netker system datapath reset-host` restores the old
  value.
- Netfilter is bypassed for container traffic, so host firewalls
  (firewalld, nftables policies) don't see it, as with Cilium's eBPF host
  routing. See [Security model](concepts/security.md).
- IPv6 packets with extension headers aren't translated in BPF. They fall
  back to the host stack and nftables masquerade, so without nftables
  they aren't masqueraded.

## Legacy datapath

- Published ports aren't reachable through `127.0.0.1`, and are published
  on IPv4 only.
- IPv6 is forwarded through the host stack.

## IPv6

- Only L3 networks get IPv6. Containers get an address, routes and
  `/etc/hosts` entries. See [Networking](concepts/networking.md).
- Enabling IPv6 forwarding moves interfaces with `accept_ra=1` to
  `accept_ra=2`, so the host keeps its own router-advertised addresses.

## Containers

- There is no shim yet, so exit codes of detached containers aren't
  recorded, and `--rm` works only for foreground runs.
- No seccomp profile, and no CPU, memory or PID limits.
- Names resolve through `/etc/hosts`, not a DNS server. Containers on a
  shared network see each other by name, hostname and short ID, and the
  files are rewritten when containers join or leave. Unlike with Docker's
  DNS, stopped containers stay listed (they keep their addresses), and
  tools that skip `/etc/hosts`, like `dig`, don't see the names.
