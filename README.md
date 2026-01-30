# BPF CIDR Allowlist Sandbox (TC + netns)

A minimal eBPF + libbpf example that creates a new network namespace, runs a program inside it, and blocks all IPv4 traffic unless the source (ingress) or destination (egress) matches an allowed CIDR. CIDRs are provided at runtime and stored in a BPF LPM trie map. Only the process inside the new namespace is affected.

```
Host netns                              Sandbox netns
+-----------------------------+         +----------------------------------+
| veth_host 10.200.1.1        |<------->| veth_ns 10.200.1.2               |
| NAT (optional via --uplink) |         | TC ingress/egress + LPM allowlist|
+-----------------------------+         +-----------------+----------------+
                                                           |
                                                           v
                                                     program args...
```

## Build

```
cmake -S . -B build
cmake --build build
```

## Run

Basic sandbox (no external access unless you add host routes/NAT):

```
sudo ./build/block_cidrs --allow 1.1.1.1/32 -- /usr/bin/curl https://1.1.1.1
```

Allow unprivileged `ping` inside the sandbox (copies host `ping_group_range`):

```
sudo ./build/block_cidrs --allow-ping --allow 1.1.1.1/32 -- /usr/bin/ping -c1 1.1.1.1
```

Enable NAT to reach the outside via a host uplink interface:

```
sudo ./build/block_cidrs --uplink wlan0 --allow 1.1.1.1/32 -- /usr/bin/curl https://1.1.1.1
```

Press Ctrl-C to stop and detach.

## Notes

- Non-IPv4 is dropped by default; ARP is allowed so IPv4 can resolve neighbors.
- Requires CAP_BPF and CAP_NET_ADMIN (typically via `sudo`).
- Uses `ip` and `iptables` from userspace to set up the namespace and NAT.
- When run via `sudo`, the sandboxed program drops to the original user (SUDO_UID/GID).
- `--allow-ping` syncs the host `net.ipv4.ping_group_range` into the sandbox.
- The loader looks for `block_cidrs.bpf.o` next to the executable.
