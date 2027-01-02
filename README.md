# wg-mesh

Zero-config, decentralized, **post-quantum authenticated** WireGuard mesh daemon in a single static Go binary (`CGO_ENABLED=0`).

Deploy on any number of Linux servers, routers, edge devices, or NAT-ed hosts using **only a single shared PSK** — no central control server, no manual peer list management, and **strictly single-layer WireGuard data-plane encryption** across direct, NAT-traversed, and relayed paths.

## Features

- **Single-PSK Zero-Config Joining**: Generate one 256-bit random PSK (`wg-mesh gen-psk`). Every node generates its own local WireGuard and post-quantum keys (`0600`, never leaving the host), discovers peers automatically, picks the smallest free IP in the subnet (with immutable First-Come, First-Served anti-hijack locking), and syncs kernel WireGuard live via `wg syncconf <iface> /dev/stdin`.
- **1-RTT, Single-MTU Post-Quantum Control Plane (Pure Go, DFR = 0)**:
  - Hybrid pure-djb + `SHA-512` suite: **Classic McEliece-348864f** (static PQ identity) + **static & ephemeral X25519** (hybrid classical+PQ ownership proof) + **Streamlined NTRU Prime (`sntrup761`)** + **ChaCha20-Poly1305** + **SHA-512**.
  - **32-byte Static Key Config**: Static peer identities stay compact (`PQKeyID = SHA-512(...)[:32]`, 44-char Base64, supports `--peer-pq-key <ip>=<32B>`). Full `261 KB` Classic McEliece public keys are exchanged once over a strictly isolated Phase 0 PSK + ephemeral PQ + static X25519 bootstrap channel (never mutating live peer state), verified against the 32-byte fingerprint (and any `--peer-pq-key` pin), and cached locally (`0600`).
  - **Per-Pair Periodic PQ Rekey (Memory-Only Forward Secrecy)**: Steady-state 1-RTT handshakes (`1367 B` init / `1220 B` resp) rotate a dedicated post-quantum WireGuard `PresharedKey` for every peer pair every 120s and apply it directly to kernel WireGuard via `wg syncconf /dev/stdin` without persisting ephemeral keys to `wireguard.conf`.
  - **Stealth & Hardening**: Constant-time `MAC1` gate before KEM/DH (silent drop on invalid packets), `TAI64N` ±120s + per-peer monotonic timestamp replay defense, session index transcript binding, 10m hard session lifetime & nonce ceiling, RFC 6479 2048-packet transport replay window, two-phase responder confirmation, and bounded async handshake/DHT/discovery worker pools.
- **Serverless Multi-Layer Discovery (Privacy-Hardened, Zero-Gap Rollover)**:
  - Global **BitTorrent Mainline DHT (BEP 5)** + public **UDP/HTTPS Trackers (BEP 15 / BEP 3)** (no default plaintext HTTP trackers, generic client headers) using a **daily rotating** one-way `info_hash` derived from the PSK with a **symmetric ±2h Pre-Warm + Grace dual-announce overlap** (pre-warms the next day's DHT/Tracker 2 hours before `00:00 UTC` and drains the previous day for 2 hours after, tolerating clock skew with zero disconnect; `--static-infohash` available if needed).
  - Authenticated **Gossip Peer Exchange** (auto-batched below MTU, strict IPv4 endpoint validation) and optional `--bootstrap` seed endpoints.
  - **LAN-First Peering**: Automatically detects same-LAN peers on physical RFC1918 interfaces and upgrades to direct LAN WireGuard without WAN hairpins.
- **Strictly Single-Layer Data Plane (Zero Double Encryption, Zero Extra Data-Plane MAC Overhead) & NAT Traversal**:
  - **Native Kernel WireGuard (`direct`, `+0 B`)**: LAN-to-LAN, public-to-public, public-to-NAT passive roaming, and automatic Cone-NAT `:51820` hole punching.
  - **Raw Control-Port Multiplex (`direct-nat`, `+1 B`)**: When `:51820` is blocked by NAT, bridges raw WireGuard packets over `:51821` with `+1 B` framing (inner WG AEAD authenticates payload; zero data-plane control state mutation — mode switches occur strictly via encrypted `MsgLinkHint`; strict loopback source-port binding).
  - **Zero-Crypto Circuit-Authenticated Auto-Relay (`relay`, `+5 B` ingress & egress)**: Uses an explicit encrypted relay circuit state machine (`MsgRelayCircuitOpen`/`Ack`/`Bind`) assigning secret, 120s-rotated random 32-bit `CircuitID`s + strict source `IP:Port` binding + burst-miss auto-rotation (eliminates off-path UDP reflection and static ShortID collisions with zero per-packet MAC overhead and in-place 5-byte rewrite; MTU `1376`, single-MTU `<= 1441 B`).

## Architecture Overview

See [docs/DESIGN.md](docs/DESIGN.md) for the full cryptographic specification, packet wire formats, NAT traversal state machine, and FCFS IP registry rules.

## Prerequisites

### Linux

- Kernel WireGuard (`wireguard` module) or `wireguard-go`
- `wg` (`wireguard-tools`) and `ip` (`iproute2`) in `PATH`

### Windows

- Embedded userspace WireGuard (no separate `wg` install required)
- `wintun` driver; run elevated when creating the tunnel adapter

### macOS

- **No kernel WireGuard module**; wg-mesh embeds **wireguard-go** and creates a **`utun`** interface (same model as the official macOS WireGuard app)
- System **`ifconfig`** assigns the mesh IPv4 address, MTU `1376`, and brings the interface up; **`route`** installs a `-net` route for the mesh CIDR via the `utun` interface (macOS does not infer this from the address alone)
- **Does not require** a separate `wireguard-go` binary or `wg` in `PATH` for normal operation (the static binary bundles userspace WireGuard)
- Run with **root** (`sudo`) to create `utun` and configure addresses
- Default `--iface` is **`utun`** (auto-picks a free `utunN`); you may pin a slot with e.g. `--iface utun5`

Go 1.26+ is required when building from source on all platforms.

## Build

```bash
# Build for current host (static binary, CGO_ENABLED=0)
make build

# Cross-compile for Linux, Windows, and macOS (amd64/arm64)
make build-all

# Run the full test suite with the Go race detector
make test
```

## Quick Start

### 1. Generate a shared PSK (once per mesh)

```bash
sudo ./wg-mesh gen-psk --out /etc/wg-mesh/psk.key
```

Securely distribute `/etc/wg-mesh/psk.key` (`chmod 600`) to all nodes joining the mesh (for example via 1Password, Ansible Vault, or `scp`).

### 2. Start `wg-mesh` on each node

```bash
# Auto-assign the smallest free IP in 192.168.38.0/24
sudo ./wg-mesh run --psk-file /etc/wg-mesh/psk.key

# Or pin a specific mesh IP and hostname
sudo ./wg-mesh run \
  --psk-file /etc/wg-mesh/psk.key \
  --state-dir /etc/wg-mesh \
  --ip 192.168.38.1 \
  --hostname node-a
```

### 3. Inspect live mesh status and IP registry

```bash
sudo ./wg-mesh status
sudo ./wg-mesh status --json
sudo ./wg-mesh registry
```

## Firewall Notes

- **UDP `51820`**: WireGuard data plane
- **UDP `51821`**: Multiplexed PQ control plane, BEP 5 DHT, and single-layer NAT/relay fallback

On public/relay nodes with restrictive inbound firewalls, allow inbound UDP `51820:51821`. Both ports enforce cryptographic authentication and silently drop unauthorized traffic.

## CLI Options (`wg-mesh run`)

| Flag | Default | Description |
|---|---|---|
| `--psk` / `--psk-file` / `WG_MESH_PSK` | *(required)* | 256-bit master PSK (Base64 or hex) |
| `--subnet` | `192.168.38.0/24` | Mesh IPv4 CIDR subnet |
| `--iface` | `wg-mesh0` | WireGuard interface name |
| `--state-dir` | `/etc/wg-mesh` | Directory for `wireguard.conf`, `ip-registry.json`, `pq-static.key`, `pq-pk-cache/`, and socket |
| `--ip` | *(auto)* | Optional pinned mesh IP (default: smallest free IP) |
| `--strict-ip` | `false` | Fail instead of auto-reselecting if pinned IP conflicts |
| `--hostname` | system hostname | Node display name in `status` / `registry` |
| `--wg-port` | `51820` | UDP ListenPort for WireGuard |
| `--control-port` | `51821` | UDP port for PQ control plane + BEP 5 DHT |
| `--dht` / `--dht-bootstrap` | `true` | Enable BitTorrent Mainline DHT and optional custom bootstrap routers |
| `--tracker` / `--trackers` | `true` | Enable public UDP/HTTPS BT Trackers and optional custom tracker URLs |
| `--static-infohash` | `false` | Disable 24h rotating discovery `info_hash` (use legacy static `info_hash`) |
| `--bootstrap` | *(empty)* | Optional comma-separated seed control endpoints (`host:port`) |
| `--allow-relay` | `true` | Allow relaying encrypted WireGuard packets for authenticated peers |
| `--peer-pq-key` | *(empty)* | Optional static 32-byte `PQKeyID` pins (`ip=base64_or_hex,...`) |
| `--exclude-lan-subnet` | *(empty)* | Optional private CIDRs to exclude from LAN-first peering (e.g. another overlay VPN) |
| `--probe-interval` | `4s` | Link health probe and auto-switching interval |
| `--pq-rekey-interval` | `120s` | Periodic 1-RTT post-quantum `PresharedKey` rotation interval |
| `--no-wg` | `false` | Dry-run mode: write `wireguard.conf` without invoking `ip`/`wg` |

## Example systemd Unit

```ini
[Unit]
Description=wg-mesh post-quantum WireGuard mesh daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/wg-mesh run --psk-file /etc/wg-mesh/psk.key --state-dir /etc/wg-mesh
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

## Security Notice

- Never commit `psk.key`, `wireguard.conf`, `pq-static.key`, or `ip-registry.json` to version control.
- For high-assurance environments where even compromise of the shared PSK must not allow node impersonation, pin peer 32-byte `PQKeyID` fingerprints via `--peer-pq-key`.

## License

[MIT](LICENSE)
