# Network namespace integration tests

`run.sh` builds a three-namespace topology on a Linux host and drives the real
daemons through it:

- `vps` runs `otailrouter server`.
- `exit` runs `otailrouter exit` and masquerades onto its uplink.
- `internet` is a stand-in for a public host.

The script checks end-to-end ICMP, automatic re-handshake after a server restart,
and eviction of the active exit node after `server token regenerate`.

It needs root privileges because it creates namespaces and TUN devices. It is a
reference harness and is not run by `cargo test`.

```
cargo build --release
sudo ./tests/netns/run.sh "$(pwd)/target/release/otailrouter"
```

Extend it with `iperf3` for throughput and latency checks, or add `wg` inside the
`vps` namespace to exercise WireGuard-inside-tunnel routing.
