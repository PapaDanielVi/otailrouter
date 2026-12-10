Technical Implementation Plan: otailrouter

An open-source, high-performance Rust CLI & daemon for tunneling raw Layer-3 IP packets from a VPS/Dedicated Server to a single connected Exit Node over TLS 1.3, routing traffic out through the exit node's WAN/Wi-Fi.

---

1. Architecture Overview

otailrouter compiles to a single static binary operating in two daemon modes (server and exit) plus control/management subcommands.

Core Data Path
[VPS Apps / VPN (WireGuard, OpenVPN, etc.)]
        │  (Raw IPv4/IPv6 packets via routing table / default gw)
        ▼
  [TUN: otail0]  (Layer 3, MTU 1380)
        │
        ▼
[otailrouter server] ──► TLS 1.3 / QUIC Datagrams (UDP) ──► [otailrouter exit]
                                                                    │
                                                                    ▼
                                                             [TUN: otail0]
                                                                    │
                                                          (IP Forwarding + NAT)
                                                                    ▼
                                                           [Exit Node Wi-Fi/WAN]

Transport Choice: QUIC (TLS 1.3 + RFC 9221 Datagrams)
- Why QUIC instead of raw TCP+TLS: Tunneling TCP packets inside a TCP stream causes TCP-over-TCP meltdown (compounded congestion control and head-of-line blocking). QUIC mandates TLS 1.3 (rustls + aws-lc-rs) for all packets while providing:
  - Unreliable Datagrams (RFC 9221): Raw IP packets travel directly in encrypted UDP datagrams—zero head-of-line blocking, preserving inner protocol semantics (TCP, UDP, ICMP, GRE, WireGuard, etc.).
  - Reliable Bidirectional Control Stream: Used for handshake, token authentication, ping/pong liveness, and telemetry.
  - UDP GSO/GRO: quinn-udp leverages Linux kernel offloading (UDP_SEGMENT / UDP_GRO) for multi-gigabit throughput with minimal syscalls.

---

2. Security & Ephemeral TLS Design

Because the server generates a fresh self-signed X.509 certificate on every start, standard CA verification cannot be used. To prevent MITM attacks during reconnects without manual cert copying, bind authentication to the TLS session using TLS Keying Material Exporters (RFC 5705 / TLS 1.3 Exporter):

1. Server Startup: Generate an ephemeral Ed25519 keypair + self-signed X.509 cert in memory (via rcgen), never reusing old certs across restarts.
2. Token Format: 256-bit cryptographically random secret encoded as otr_<base64url> (e.g., otr_9xK2...).
   - Server stores only the Argon2id or SHA-256 hash (or raw secret with 0600 permissions if needed for mutual HMAC) in /var/lib/otailrouter/token.json with atomic write + 0600 mode.
   - To allow mutual proof without exposing the token over a potentially MITM'd self-signed TLS link, store the 32-byte raw secret encrypted or 0600 root-only on both ends and use HMAC-SHA256 over the TLS Exporter secret.
3. Handshake & Mutual Auth Protocol (on Control Stream 0):
   - Both sides derive a 32-byte channel_binding = tls.export_keying_material("otailrouter-auth-v1", 32) tied uniquely to the current TLS 1.3 handshake transcript (including the server's ephemeral cert).
   - Exit -> Server: AuthHello { client_nonce, proof: HMAC(token, "client" || channel_binding || client_nonce) }
   - Server verifies: Checks proof against the single active token on disk in constant time (subtle::ConstantTimeEq).
   - Single-node enforcement: If another exit node is currently connected, either reject with ErrSlotOccupied or atomically evict the stale session if the same token reconnects (configurable; default: evict old session on valid token reconnect so fast restarts don't lock out the node). (1/4)
- Server -> Exit: AuthAck { server_nonce, proof: HMAC(token, "server" || channel_binding || client_nonce || server_nonce), assigned_tun_ip, server_tun_ip, mtu }
   - Exit verifies: Confirms the server actually possesses the token (blocks active MITM despite self-signed cert rotation).
4. Server Restart Behavior: When the server restarts, it generates a new self-signed cert; the exit node detects connection drop (via QUIC idle/ping timeout or stateless reset), reconnects, and executes the full TLS + HMAC handshake again automatically.

---

3. Workspace & Crate Structure

otailrouter/
├── Cargo.toml                  # Workspace + aggressive release profile
├── crates/
│   ├── otr-proto/              # Wire protocol (Auth, Ping/Pong, Stats, Framing)
│   ├── otr-crypto/             # Ephemeral cert gen, token gen/storage, HMAC binding
│   ├── otr-net/                # TUN creation, netlink routing, NAT/nftables helpers
│   ├── otr-ipc/                # Unix socket IPC for `status` & live token reload
│   └── otailrouter/            # Main CLI binary, server daemon, exit daemon, systemd
└── packaging/
    └── systemd/                # Reference unit files (also embedded in binary)

Key Dependencies
- Async Runtime: tokio (rt-multi-thread, net, signal, sync, time)
- QUIC / TLS 1.3: quinn, rustls (with aws-lc-rs crypto provider for AES-NI / ChaCha20 SIMD), rcgen
- TUN & Networking: tun-rs (async, multi-queue capable, Linux/macOS) + rtnetlink (configure interface IP, MTU, routes without shelling out)
- Serialization: postcard (compact binary for wire frames), serde + serde_json (IPC & token file)
- CLI & Logging: clap (derive), tracing + tracing-subscriber (journald + structured logs)
- Crypto & Security: hmac, sha2, rand (OsRng), subtle, zeroize

---

4. Networking & Routing Mechanics

Server Side (VPS)
- Creates TUN interface otail0 (default point-to-point subnet 10.200.0.1/30, configurable).
- Brings interface UP with MTU 1380 (leaves headroom for IPv6/IPv4 + UDP + QUIC headers to avoid fragmentation).
- Routing Loop Prevention (Critical):
  - If the developer sets the VPS default gateway to otail0, the server's own QUIC UDP packets to the exit node would loop back into otail0.
  - Solution: Mark the server's QUIC UDP socket with SO_MARK (e.g., 0x4f54 / 20308) and document/provide a helper command (otailrouter server route-apply) that sets a Linux policy routing rule:
    - ip rule add fwmark 0x4f54 lookup main pref 100
    - ip route add default dev otail0 table 200 (or main table with an explicit fwmark bypass + SSH management bypass).
  - Any VPN server on the VPS (WireGuard wg0, OpenVPN tun0, etc.) can simply route its client subnet via otail0 using standard ip rule / ip route.

Exit Node Side (Home / Wi-Fi Device)
- Creates TUN interface otail0 (10.200.0.2/30, MTU 1380).
- Enables IP forwarding (net.ipv4.ip_forward = 1, optional IPv6).
- Applies NAT/Masquerade on outbound traffic exiting the default WAN/Wi-Fi interface (auto-detected via netlink default route, or overridden with --egress-iface wlan0):
  - Uses nftables (preferred) with a dedicated table inet otailrouter so cleanup on shutdown is atomic (nft delete table inet otailrouter) without touching the user's existing firewall rules.
  - Adds MSS clamping (tcp flags syn tcp option maxseg size set rt mtu) to prevent PMTUD blackholes on Wi-Fi/PPPoE links.
- Routes return traffic back through otail0 -> QUIC datagram -> VPS otail0.

---

5. Control Protocol, Liveness & Telemetry

Wire Framing (Control Stream)
Length-prefixed postcard frames (u16 length + payload):
- AuthHello / AuthAck / AuthReject(Reason)
- Ping { seq: u64, tx_timestamp_ns: u64 }
- Pong { seq: u64, echo_tx_ns: u64 } (2/4)
- TokenRevoked (sent before closing if developer regenerates token)

Ping/Pong Liveness & Auto-Reconnect
- Interval: Send Ping every 3s (configurable).
- Dead-peer detection: If 3 consecutive pings go unacknowledged (9s total) or QUIC raises a connection error:
  - Server: Drops the active session, logs disconnect reason + session summary, clears active peer state, and resumes listening.
  - Exit Node: Logs the timeout, tears down the QUIC connection cleanly, and enters an exponential backoff reconnect loop (1s -> 2s -> 4s -> 8s -> max 30s + random jitter).
  - Step-by-step connection logs emitted on every phase: Resolving -> Dialing -> TLS 1.3 Handshake -> Token Auth -> Tunnel Active -> Reconnecting.

Speed & Data Usage Reporting
- Maintain lock-free AtomicU64 counters on the hot path:
  - tx_bytes, rx_bytes, tx_packets, rx_packets, dropped_packets
- A background 1-second ticker computes:
  - Rolling instantaneous speed (tx_bps, rx_bps via EWMA or 1s delta).
  - Cumulative session totals and lifetime totals.
  - Current RTT (from latest Pong), uptime, and reconnect count.
- Exposed via:
  - Periodic structured log lines on the exit node (e.g., every 60s, configurable).
  - Real-time snapshot via local Unix domain socket (/run/otailrouter/server.sock and /run/otailrouter/exit.sock) queried by otailrouter status.

---

6. CLI Command Design

Server Commands
- otailrouter server start [--listen 0.0.0.0:4433] [--iface otail0] [--cidr 10.200.0.1/30]
  - Starts the server daemon, generates fresh self-signed TLS cert, brings up TUN, listens for exit node.
- otailrouter server token show
  - Displays the current join token and ready-to-copy join command.
- otailrouter server token regenerate
  - Generates a new 256-bit token, atomically overwrites /var/lib/otailrouter/token.json, and notifies the running server via IPC to immediately disconnect any exit node using the old token.
- otailrouter server status [--json] [--watch]
  - Queries server IPC socket: shows service state, cert fingerprint & generation time, TUN interface status, connected exit node IP, RTT, uptime, and live throughput/data usage.
- otailrouter server install-service / uninstall-service
  - Writes /etc/systemd/system/otailrouter-server.service, reloads systemd, enables & starts it.

Exit Node Commands
- otailrouter join <SERVER_IP:PORT> --token <TOKEN> [--egress-iface auto] [--install-service]
  - Validates inputs, writes config (/etc/otailrouter/exit.toml, mode 0600), and either runs in foreground or installs/starts the systemd service.
- otailrouter exit start [--config /etc/otailrouter/exit.toml]
  - Runs the exit daemon (invoked by systemd).
- otailrouter exit status [--json] [--watch]
  - Queries exit IPC socket: shows connection state, server endpoint, handshake status, RTT, real-time upload/download speed (Mbps), total transferred data (MB/GB), and reconnect count.
- otailrouter exit leave
  - Stops service, cleans up nftables NAT table & TUN, removes saved credentials.

---

7. Systemd Service Design

Both units run with least-privilege Linux capabilities rather than unrestricted root where possible.

otailrouter-server.service
- ExecStart=/usr/local/bin/otailrouter server start --config /etc/otailrouter/server.toml
- Restart=always, RestartSec=2
- AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
- LimitNOFILE=1048576
- StandardOutput=journal, StandardError=journal (viewable via journalctl -u otailrouter-server -f)
- After=network-online.target, WantedBy=multi-user.target

otailrouter-exit.service
- ExecStart=/usr/local/bin/otailrouter exit start --config /etc/otailrouter/exit.toml
- Restart=always, RestartSec=2
- AmbientCapabilities=CAP_NET_ADMIN (for TUN + nftables NAT)
- After=network-online.target, Wants=network-online.target, WantedBy=multi-user.target

---
8. Performance & Rust Optimization Strategy

Compiler & Cargo Profile (Cargo.toml)
[profile.release]
opt-level = 3
lto = "fat"
codegen-units = 1
panic = "abort"
strip = true
- Optional target builds with RUSTFLAGS="-C target-cpu=native" for VPS-specific builds (enables AVX2/AES-NI/SHA-NI).

Hot Path Engineering (Zero-Allocation Packet Loop)
- Hot loop structure: Two dedicated async tasks per active tunnel:
  1. tun_to_quic: Reads raw IP packet from TUN into a pre-allocated BytesMut buffer -> checks packet length -> calls conn.send_datagram(buf.freeze()) -> increments AtomicU64 counters.
  2. quic_to_tun: Awaits conn.read_datagram() -> writes bytes directly to TUN fd -> increments AtomicU64 counters.
- Buffer Pooling: Reuse fixed-size buffers (2048 bytes) via a ring/slab or BytesMut::reserve so steady-state packet forwarding performs zero heap allocations.
- Socket Buffers: Tune UDP socket SO_RCVBUF / SO_SNDBUF to 4MB–8MB to absorb Wi-Fi bursts without kernel drops.
- Crypto Acceleration: Use rustls with aws-lc-rs (assembly-optimized AES-256-GCM and ChaCha20-Poly1305).
- QUIC Tuning: Configure quinn::TransportConfig with large datagram send/receive buffers (4MB), disabled congestion window collapse on brief Wi-Fi jitter where appropriate, and keepalive aligned with the control ping/pong.

---

9. Phased Implementation Roadmap

Phase 1: Core Protocol & Crypto (otr-proto, otr-crypto)
- Implement token generation, atomic 0600 persistence, and regeneration.
- Implement ephemeral Ed25519 self-signed cert generation (rcgen) on every startup.
- Implement QUIC client/server wrapper with TLS 1.3 Exporter + HMAC-SHA256 mutual handshake.
- Unit tests: valid auth, wrong token rejection, MITM cert-swap detection, token regeneration invalidation.

Phase 2: TUN & Packet Forwarding (otr-net)
- Implement async TUN interface creation (tun-rs) + IP/MTU assignment via rtnetlink.
- Build zero-allocation bidirectional tun <-> quic datagram forwarding loop.
- Implement SO_MARK on server UDP socket to prevent VPS default-gateway routing loops.
- Implement exit node IP forwarding + isolated nftables NAT/masquerade & MSS clamping with clean teardown on SIGINT/SIGTERM.

Phase 3: Liveness, Reconnect & Telemetry
- Implement control-stream Ping/Pong loop, RTT calculation, and dead-peer timeout.
- Implement exit node auto-reconnect with exponential backoff + jitter and step-by-step tracing logs.
- Add AtomicU64 byte/packet counters and 1s rolling bandwidth estimator.

Phase 4: CLI, IPC & Systemd (otr-ipc, otailrouter)
- Build Unix socket IPC server/client for live status queries and live token regenerate hot-reloading.
- Implement full clap CLI (server, exit, join, status).
- Embed systemd unit templates and implement install-service / uninstall-service.

Phase 5: Integration Testing & Benchmarking
- Network namespace (netns) integration test suite: Spin up 3 Linux network namespaces (vps, exit, internet) in CI to verify:
  - End-to-end ICMP, TCP, UDP, and WireGuard-inside-tunnel routing.
  - Server restart -> new cert -> automatic exit reconnect & re-handshake.
  - Token regeneration -> active exit node immediately kicked -> reconnect fails with old token, succeeds with new token.
- Throughput & latency benchmarks: iperf3 + ping across namespaces to verify zero-allocation hot path and tune MTU/socket buffers.
