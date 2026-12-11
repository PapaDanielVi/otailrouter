# otailrouter

[![CI](https://github.com/PapaDanielVi/otailrouter/actions/workflows/ci.yml/badge.svg)](https://github.com/PapaDanielVi/otailrouter/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Rust CLI and daemon that tunnels raw Layer-3 IP packets from a VPS to a single
exit node over TLS 1.3 / QUIC, then routes the traffic out through the exit
node's WAN or Wi-Fi link.

Two daemons do the work. `otailrouter server` runs on the VPS, owns a TUN device
and speaks QUIC to exactly one exit node. `otailrouter exit` runs on the home
machine, owns its own TUN device, enables forwarding and masquerades tunnelled
traffic onto its default uplink.

## Why QUIC

Tunnelling IP packets over a TCP stream reintroduces head-of-line blocking and
stacks two congestion controllers on top of each other. otailrouter uses QUIC
with RFC 9221 datagrams instead: inner IP packets ride in unreliable encrypted
datagrams while a reliable bidirectional control stream handles authentication,
ping/pong and telemetry. TLS 1.3 is mandatory in QUIC, so every datagram is
encrypted and authenticated.

## Security model

The server mints a fresh Ed25519 keypair and self-signed certificate on every
start, so there is no stable certificate to pin. Authentication is bound to the
live TLS session instead:

1. Both peers derive a 32-byte channel binding with the TLS exporter under the
   label `otailrouter-auth-v1`.
2. The exit node sends `AuthHello` with a random nonce and
   `HMAC-SHA256(token, "client" || binding || client_nonce)`.
3. The server verifies that proof in constant time, then replies with
   `AuthAck` carrying its own nonce and
   `HMAC-SHA256(token, "server" || binding || client_nonce || server_nonce)`.
4. The exit node verifies the server proof before trusting the session.

A man-in-the-middle that terminates TLS on each side ends up with two different
channel bindings, so neither side can produce a proof the other accepts. Tokens
are 256 bits of OS entropy, formatted as `otr_<base64url>`, and stored `0600` on
disk.

## Workspace layout

```
crates/
  otr-proto   Control frame definitions, length-prefixed framing, shared constants
  otr-crypto  Ephemeral certificate generation, token storage, HMAC proofs, QUIC configs
  otr-net     TUN device, interface/routing helpers, nftables NAT and MSS clamping
  otr-ipc     Unix socket request/response types and transport
  otailrouter CLI, server daemon, exit daemon, telemetry, systemd integration
packaging/systemd   Reference unit files (also embedded in the binary)
tests/netns         Linux network-namespace integration harness
```

## Build

```
cargo build --release
```

The release profile is tuned for throughput: fat LTO, a single codegen unit,
`panic = "abort"` and symbol stripping. For a VPS-specific build you can add
`RUSTFLAGS="-C target-cpu=native"`.

macOS builds compile, but the TUN, routing and nftables paths are Linux only and
return an `Unsupported` error at runtime. The target platform is Linux.

## Quick start

On the server:

```
otailrouter server token show                 # prints the token and a join command
otailrouter server start --listen 0.0.0.0:4433
```

On the exit node:

```
otailrouter join 203.0.113.10:4433 --token otr_... --install-service
```

Both daemons expose a status socket. Query it with:

```
otailrouter server status --watch
otailrouter exit status --json
```

## Commands

Server: `server start`, `server token show`, `server token regenerate`,
`server status`, `server install-service`, `server uninstall-service`,
`server route-apply`.
Exit: `exit start`, `exit status`, `exit leave`, `exit install-service`,
`exit uninstall-service`, plus the one-shot `join`.

`server token regenerate` writes a new token, then asks the running server over
IPC to reload it. The server sends `TokenRevoked`, drops the current exit node,
and rejects reconnects that still present the old token.

## Routing loop prevention

If the VPS default gateway points at `otail0`, the server's own QUIC packets
would loop back into the tunnel. The server marks its UDP socket with `SO_MARK`
`0x4f54` on Linux and `server route-apply` installs the matching policy rule:

```
ip rule add fwmark 0x4f54 lookup main pref 100
ip route add default dev otail0 table 200
```

VPN servers on the VPS can then route their client subnets at `otail0` with
ordinary `ip rule` / `ip route` rules.

## VPS default-gateway redirect

The tunnel only carries traffic you route into `otail0` yourself. To send every
packet the VPS originates through the exit node, start the server with
`--redirect-gateway` (or set `redirect_gateway = true` in the config):

```
otailrouter server start --redirect-gateway
```

On start the server installs two policy rules. Marked QUIC packets, meaning the
server's own link to the exit node, keep using the physical uplink. Everything
else follows a dedicated table whose only route points at `otail0`:

```
ip rule add fwmark 0x4f54 lookup main pref 100
ip route replace default dev otail0 table 200
ip rule add from all lookup 200 pref 200
```

The main routing table is never modified, so on SIGINT/SIGTERM the rules are
removed and table 200 is flushed, restoring normal routing. A crash under
`panic = "abort"` cannot run that cleanup, so a marker file in the run directory
lets the next start restore the default route before it does anything else.

This path needs Linux and `CAP_NET_ADMIN`. Once the default route points at the
tunnel, inbound management access such as SSH can break, because replies to the
outside world now leave through the exit node. Add a higher-priority `ip rule`
for your management source, or manage the VPS out of band.

## Exit-node NAT

The exit node enables IPv4 forwarding, then installs an isolated nftables table
`inet otailrouter` with masquerade on the egress interface, forwarding rules and
TCP MSS clamping. Cleanup is a single atomic `delete table`, so a crash or
SIGTERM never leaves half-applied rules behind.

## Configuration

Default paths, all overridable by `--config` or environment variables:

- `/etc/otailrouter/server.toml` (`OTAILROUTER_SERVER_CONFIG`)
- `/etc/otailrouter/exit.toml` (`OTAILROUTER_EXIT_CONFIG`)
- `/var/lib/otailrouter/token.json` (`OTAILROUTER_TOKEN_FILE`)
- `/run/otailrouter/{server,exit}.sock`

Ready-to-edit templates live in [`examples/server.toml.example`](examples/server.toml.example)
and [`examples/exit.toml.example`](examples/exit.toml.example). Both are parsed by
the test suite, so they always match the daemon's schema. Exit configuration
containing the token is written `0600`.

## Development

`make` lists every task. The common ones:

| Command | What it does |
| --- | --- |
| `make build` | Debug build of the workspace |
| `make release` | Optimized release binary at `target/release/otailrouter` |
| `make check` | Type-check everything without codegen |
| `make fmt` | Format with rustfmt |
| `make clippy` | Lint, denying warnings |
| `make test` | Run the unit suite |
| `make test-netns` | Run the Linux namespace harness as root |
| `make verify` | Format check, clippy and tests in one gate |

Everything is plain `cargo` underneath, so the Makefile is a convenience layer,
not a build system you have to use.

## Continuous integration

`.github/workflows/ci.yml` runs formatting, clippy and the test matrix on Linux
and macOS for every push and pull request. `.github/workflows/release.yml` builds
tagged releases for Linux and macOS (`x86_64` and `aarch64`), attaches checksums
and publishes a GitHub Release. `.github/workflows/docker.yml` builds and pushes
a multi-arch image to GHCR on version tags and releases only, and Dependabot
keeps Cargo and Actions dependencies current.

## Testing

```
make test
```

Unit tests cover token lifecycle, certificate generation, HMAC proof matching,
frame round-trips, IPC round-trips and example-config parsing. For end-to-end
coverage of ICMP, TCP, UDP, WireGuard-in-tunnel, server restart re-handshake and
token rotation, use the Linux namespace harness in `tests/netns/`.

## Implementation notes

A few choices differ from the original design document, driven by keeping the
build reproducible without vendored C toolchains:

- Control frames are length-prefixed JSON rather than postcard. The framing
  layer is isolated in `otr-proto`, so swapping the codec is a local change.
- The ephemeral certificate is assembled by a small DER/X.509 encoder in
  `otr-crypto` and signed with ring's Ed25519 implementation, rather than using
  `rcgen`.
- The QUIC/TLS provider is `ring` for both the handshake and the HMAC proofs.
  Switching to `aws-lc-rs` is a feature-flag change in the manifests.

## License

MIT. See [LICENSE](LICENSE).
