#!/usr/bin/env bash
#
# Linux network-namespace integration harness for otailrouter.
#
# Creates three namespaces:
#
#   vps (10.9.0.1) <--veth--> (10.9.0.2) exit (10.10.0.2) <--veth--> (10.10.0.1) internet
#
# Then starts the server in `vps`, the exit daemon in `exit`, and verifies that
# traffic routed into the VPS TUN device reaches the `internet` namespace. It
# also exercises server restart re-handshake and token rotation.
#
# Requires: root, Linux, iproute2, nftables, ping, and a built binary.
#
# Usage:
#   sudo ./tests/netns/run.sh [path-to-otailrouter]

set -euo pipefail

BIN="${1:-$(pwd)/target/release/otailrouter}"
WORK="$(mktemp -d /tmp/otr-netns.XXXXXX)"

if [[ $EUID -ne 0 ]]; then
    echo "error: must run as root" >&2
    exit 1
fi
if ! command -v ip >/dev/null || ! command -v nft >/dev/null; then
    echo "error: iproute2 and nftables are required" >&2
    exit 1
fi

log() { printf '\n== %s ==\n' "$*"; }

cleanup() {
    log "cleanup"
    pkill -f "$BIN server start" 2>/dev/null || true
    pkill -f "$BIN exit start" 2>/dev/null || true
    ip netns del vps 2>/dev/null || true
    ip netns del exit 2>/dev/null || true
    ip netns del internet 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

log "creating namespaces"
ip netns add vps
ip netns add exit
ip netns add internet

ip -n vps link add veth-vps type veth peer name veth-exit netns exit
ip -n exit link add veth-net type veth peer name veth-internet netns internet

ip -n vps addr add 10.9.0.1/24 dev veth-vps
ip -n exit addr add 10.9.0.2/24 dev veth-exit
ip -n exit addr add 10.10.0.2/24 dev veth-net
ip -n internet addr add 10.10.0.1/24 dev veth-internet

for ns in vps exit internet; do
    ip -n "$ns" link set lo up
done
ip -n vps link set veth-vps up
ip -n exit link set veth-exit up
ip -n exit link set veth-net up
ip -n internet link set veth-internet up

# Exit node's default route points at the internet namespace.
ip -n exit route add default via 10.10.0.1
ip -n internet route add 10.9.0.0/24 via 10.10.0.2

log "minting a token"
TOKEN_FILE="$WORK/token.json"
TOKEN="$("$BIN" server token show --token-file "$TOKEN_FILE" \
    | awk '/^token:/ {print $2}')"
echo "token: $TOKEN"

log "starting the server in the vps namespace"
cat >"$WORK/server.toml" <<EOF
listen = "10.9.0.1:4433"
iface = "otail0"
cidr = "10.200.0.1/30"
server_tun_ip = "10.200.0.1"
exit_tun_ip = "10.200.0.2"
mtu = 1380
token_file = "$TOKEN_FILE"
socket_path = "$WORK/server.sock"
telemetry_interval_secs = 5
EOF
ip netns exec vps "$BIN" server start --config "$WORK/server.toml" \
    >"$WORK/server.log" 2>&1 &
sleep 2

log "starting the exit daemon"
cat >"$WORK/exit.toml" <<EOF
server = "10.9.0.1:4433"
token = "$TOKEN"
iface = "otail0"
exit_tun_ip = "10.200.0.2"
mtu = 1380
egress_iface = "veth-net"
socket_path = "$WORK/exit.sock"
telemetry_interval_secs = 5
EOF
ip netns exec exit "$BIN" exit start --config "$WORK/exit.toml" \
    >"$WORK/exit.log" 2>&1 &
sleep 3

log "routing the internet subnet into the tunnel from the vps"
ip -n vps route add 10.10.0.0/24 dev otail0
if ping -c 3 -W 2 -n 10.10.0.1 >/dev/null; then
    echo "PASS: ICMP through the tunnel reached the internet namespace"
else
    echo "FAIL: ICMP did not traverse the tunnel"
    echo "--- server.log ---"; cat "$WORK/server.log"
    echo "--- exit.log ---"; cat "$WORK/exit.log"
    exit 1
fi

log "server restart should trigger an automatic exit reconnect"
pkill -f "$BIN server start" || true
sleep 1
ip netns exec vps "$BIN" server start --config "$WORK/server.toml" \
    >>"$WORK/server.log" 2>&1 &
sleep 5
if ping -c 3 -W 2 -n 10.10.0.1 >/dev/null; then
    echo "PASS: tunnel recovered after server restart"
else
    echo "FAIL: tunnel did not recover after restart"
    exit 1
fi

log "token rotation should evict the exit node"
ip netns exec vps "$BIN" server token regenerate --token-file "$TOKEN_FILE" \
    >>"$WORK/server.log" 2>&1 || true
sleep 4
if ping -c 2 -W 2 -n 10.10.0.1 >/dev/null; then
    echo "FAIL: traffic still flows after token rotation"
    exit 1
else
    echo "PASS: old-token session was dropped"
fi

echo
echo "integration run complete; logs under $WORK"
