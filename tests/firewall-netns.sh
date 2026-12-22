#!/usr/bin/env bash

set -euo pipefail

[[ ${EUID:-$(id -u)} -eq 0 ]] || {
  echo "firewall-netns.sh must run as root" >&2
  exit 1
}

for command in ip nft python3 timeout; do
  command -v "$command" >/dev/null 2>&1 || {
    echo "$command is required" >&2
    exit 1
  }
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
SERVER_NS="hvs-fw-server-$$"
CLIENT_NS="hvs-fw-client-$$"
SERVER_LINK="hvss$$"
CLIENT_LINK="hvsc$$"
CSQTT_SERVER_LINK="csqts$$"
CSQTT_CLIENT_LINK="csqtc$$"
PIDS=()

cleanup() {
  local pid
  for pid in "${PIDS[@]}"; do
    kill "$pid" >/dev/null 2>&1 || true
    wait "$pid" 2>/dev/null || true
  done
  ip netns del "$CLIENT_NS" >/dev/null 2>&1 || true
  ip netns del "$SERVER_NS" >/dev/null 2>&1 || true
  rm -rf -- "$TMP_DIR"
}
trap cleanup EXIT

fail() {
  echo "FIREWALL NETNS FAILED: $*" >&2
  exit 1
}

tcp_connect() {
  local address="$1" port="$2"
  timeout 1 ip netns exec "$CLIENT_NS" bash -c \
    'exec 3<>/dev/tcp/"$1"/"$2"' _ "$address" "$port" 2>/dev/null
}

tcp6_connect() {
  local address="$1" port="$2"
  timeout 1 ip netns exec "$CLIENT_NS" python3 -c \
    'import socket,sys; s=socket.socket(socket.AF_INET6); s.settimeout(1); s.connect((sys.argv[1], int(sys.argv[2])))' \
    "$address" "$port" 2>/dev/null
}

wait_for_listener() {
  local attempt
  for ((attempt = 0; attempt < 20; attempt++)); do
    "$@" && return 0
    sleep 0.1
  done
  return 1
}

mkdir -p "$TMP_DIR/conf" "$TMP_DIR/state"
printf '%s\n' '198.51.100.2/32' > "$TMP_DIR/blocklist.txt"

HVS_CONF_DIR="$TMP_DIR/conf"
HVS_STATE_DIR="$TMP_DIR/state"
HVS_BLOCKLIST_FILE="$TMP_DIR/blocklist.txt"
HVS_TCP_PORTS="80,443,46002"
HVS_UDP_PORTS="443,56000,46000"
HVS_UDP_RATE=1
HVS_UDP_BURST=4
HVS_DRY_RUN=1
SSH_PORT=2222
unset SSH_CONNECTION SSH_CLIENT
source "$REPO_ROOT/scripts/firewall.sh"
trap cleanup EXIT

validate_settings
collect_whitelist
collect_blocklist
collect_manual_blocklist
generate_ruleset "$TMP_DIR/firewall.nft" "$TABLE_NAME"

ip netns add "$SERVER_NS"
ip netns add "$CLIENT_NS"
ip link add "$SERVER_LINK" type veth peer name "$CLIENT_LINK"
ip link set "$SERVER_LINK" netns "$SERVER_NS"
ip link set "$CLIENT_LINK" netns "$CLIENT_NS"
ip link add "$CSQTT_SERVER_LINK" type veth peer name "$CSQTT_CLIENT_LINK"
ip link set "$CSQTT_SERVER_LINK" netns "$SERVER_NS"
ip link set "$CSQTT_CLIENT_LINK" netns "$CLIENT_NS"
ip -n "$SERVER_NS" link set "$CSQTT_SERVER_LINK" name csqtt1

ip -n "$SERVER_NS" link set lo up
ip -n "$CLIENT_NS" link set lo up
ip -n "$SERVER_NS" link set "$SERVER_LINK" up
ip -n "$CLIENT_NS" link set "$CLIENT_LINK" up
ip -n "$SERVER_NS" link set csqtt1 up
ip -n "$CLIENT_NS" link set "$CSQTT_CLIENT_LINK" up
ip -n "$SERVER_NS" address add 192.0.2.1/24 dev "$SERVER_LINK"
ip -n "$CLIENT_NS" address add 192.0.2.2/24 dev "$CLIENT_LINK"
ip -n "$SERVER_NS" address add 198.51.100.1/24 dev "$SERVER_LINK"
ip -n "$CLIENT_NS" address add 198.51.100.2/24 dev "$CLIENT_LINK"
ip -n "$SERVER_NS" address add 2001:db8::1/64 dev "$SERVER_LINK" nodad
ip -n "$CLIENT_NS" address add 2001:db8::2/64 dev "$CLIENT_LINK" nodad
ip -n "$SERVER_NS" address add 10.66.67.1/24 dev csqtt1
ip -n "$CLIENT_NS" address add 10.66.67.2/24 dev "$CSQTT_CLIENT_LINK"

ip netns exec "$SERVER_NS" python3 -m http.server 80 --bind 0.0.0.0 >"$TMP_DIR/tcp-80.log" 2>&1 &
PIDS+=("$!")
ip netns exec "$SERVER_NS" python3 -m http.server 8080 --bind 0.0.0.0 >"$TMP_DIR/tcp-8080.log" 2>&1 &
PIDS+=("$!")
ip netns exec "$SERVER_NS" python3 -m http.server 443 --bind 2001:db8::1 >"$TMP_DIR/tcp6-443.log" 2>&1 &
PIDS+=("$!")
ip netns exec "$SERVER_NS" python3 -m http.server 46002 --bind 0.0.0.0 >"$TMP_DIR/tcp-46002.log" 2>&1 &
PIDS+=("$!")

wait_for_listener tcp_connect 192.0.2.1 80 || fail "TCP test listener did not start"
wait_for_listener tcp_connect 192.0.2.1 8080 || fail "closed-port test listener did not start"
wait_for_listener tcp6_connect 2001:db8::1 443 || fail "IPv6 test listener did not start"
wait_for_listener tcp_connect 192.0.2.1 46002 || fail "CSQTT web test listener did not start"

ip netns exec "$SERVER_NS" nft -c -f "$TMP_DIR/firewall.nft"
ip netns exec "$SERVER_NS" nft -f "$TMP_DIR/firewall.nft"

tcp_connect 192.0.2.1 80 || fail "allowed TCP service is unreachable"
ip -n "$SERVER_NS" neighbour flush dev "$SERVER_LINK" >/dev/null
ip -n "$CLIENT_NS" neighbour flush dev "$CLIENT_LINK" >/dev/null
tcp6_connect 2001:db8::1 443 || fail "allowed IPv6 TCP service is unreachable"
tcp_connect 192.0.2.1 46002 || fail "CSQTT web panel port is unreachable"
if tcp_connect 192.0.2.1 8080; then
  fail "unlisted TCP port is reachable"
fi
for port in 80 8080; do
  if tcp_connect 10.66.67.1 "$port"; then fail "tunnel exposed host TCP/$port"; fi
done
if ip netns exec "$SERVER_NS" nft list chain inet "$TABLE_NAME" forward >/dev/null 2>&1; then
  fail "forward chain must remain available to WDTT and CSQTT"
fi

UDP_EXTRA_RESULT="$TMP_DIR/udp-extra"
ip netns exec "$SERVER_NS" python3 - "$UDP_EXTRA_RESULT" <<'PY' &
import select
import socket
import sys
import time

sockets = {}
for port in (56000, 46000):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    sockets[sock] = port
received = set()
deadline = time.monotonic() + 2
while time.monotonic() < deadline and len(received) < len(sockets):
    readable, _, _ = select.select(list(sockets), [], [], max(0, deadline - time.monotonic()))
    for sock in readable:
        sock.recvfrom(2048)
        received.add(sockets[sock])
with open(sys.argv[1], "w", encoding="ascii") as output:
    output.write(" ".join(str(port) for port in sorted(received)))
PY
UDP_EXTRA_PID="$!"
PIDS+=("$UDP_EXTRA_PID")
sleep 0.2
ip netns exec "$CLIENT_NS" python3 - <<'PY'
import socket

# Saturate one service from this address before probing the other two.
for offset in range(12):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("192.0.2.2", 42000 + offset))
        sock.sendto(b"test", ("192.0.2.1", 443))
for offset, port in enumerate((56000, 46000)):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("192.0.2.2", 41000 + offset))
    sock.sendto(b"test", ("192.0.2.1", port))
    sock.close()
PY
wait "$UDP_EXTRA_PID"
[[ "$(<"$UDP_EXTRA_RESULT")" == "46000 56000" ]] \
  || fail "WDTT or CSQTT UDP port is unreachable"

sleep 2
UDP_RESULT="$TMP_DIR/udp-count"
ip netns exec "$SERVER_NS" python3 - "$UDP_RESULT" <<'PY' &
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 443))
sock.settimeout(2)
count = 0
try:
    while True:
        sock.recvfrom(2048)
        count += 1
except socket.timeout:
    pass
with open(sys.argv[1], "w", encoding="ascii") as output:
    output.write(str(count))
PY
UDP_PID="$!"
PIDS+=("$UDP_PID")
sleep 0.2
ip netns exec "$CLIENT_NS" python3 - <<'PY'
import socket

for offset in range(10):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("192.0.2.2", 40000 + offset))
    sock.sendto(b"test", ("192.0.2.1", 443))
    sock.close()
PY
wait "$UDP_PID"
UDP_COUNT="$(<"$UDP_RESULT")"
[[ "$UDP_COUNT" =~ ^[0-9]+$ && "$UDP_COUNT" -ge 1 && "$UDP_COUNT" -lt 10 ]] \
  || fail "UDP new-flow limiter received $UDP_COUNT of 10 packets"

apply_whitelist() {
  WHITELIST="$1"
  collect_whitelist
  generate_ruleset "$NFT_FILE" "$TABLE_NAME" 1
  ip netns exec "$SERVER_NS" nft -f "$NFT_FILE"
}

# Probe both families with real datagrams, including after clearing the list.
udp_probe() {
  local expected="$1" pid
  rm -f "$TMP_DIR/ready"
  ip netns exec "$SERVER_NS" python3 - "$TMP_DIR/ready" "$expected" <<'PY' &
import pathlib, selectors, socket, sys
poll = selectors.DefaultSelector()
for family, addr in [(socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")]:
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((addr, 443))
    poll.register(sock, selectors.EVENT_READ)
pathlib.Path(sys.argv[1]).touch()
seen = []
while events := poll.select(1):
    for key, _ in events:
        seen.append(key.fileobj.recv(16).decode())
assert "".join(sorted(seen)) == sys.argv[2], seen
PY
  pid=$!
  wait_for_listener test -f "$TMP_DIR/ready" || fail "UDP probe failed to start"
  ip netns exec "$CLIENT_NS" python3 - <<'PY'
import socket
for family, addr, data in [(socket.AF_INET, "192.0.2.1", b"4"), (socket.AF_INET6, "2001:db8::1", b"6")]:
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.sendto(data, (addr, 443))
PY
  wait "$pid" || fail "wrong UDP 443 whitelist policy"
}

apply_whitelist '192.0.2.127/25'
udp_probe 4
tcp6_connect 2001:db8::1 443 || fail "UDP whitelist restricted TCP 443"
if tcp_connect 192.0.2.1 8080; then fail "whitelist opened an unrelated port"; fi
apply_whitelist '2001:db8::ffff/65'
udp_probe 6
tcp_connect 192.0.2.1 80 || fail "UDP whitelist restricted HTTP"
apply_whitelist ''
udp_probe 46

printf '%s\n' '192.0.2.127/25' '192.0.2.2' '2001:db8::ffff/65' '2001:db8::2' '198.51.100.2' > "$MANUAL_BLOCKLIST_FILE"
collect_manual_blocklist
generate_ruleset "$TMP_DIR/manual.nft" "$TABLE_NAME" 1
ip netns exec "$SERVER_NS" nft -c -f "$TMP_DIR/manual.nft"
ip netns exec "$SERVER_NS" nft -f "$TMP_DIR/manual.nft"
if tcp_connect 192.0.2.1 80 || tcp6_connect 2001:db8::1 443; then
  fail "manually blocked subnet reached an allowed TCP service"
fi
# Capture the whole chain before grep -q can close the pipe on nft.
PREROUTING="$(ip netns exec "$SERVER_NS" nft list chain inet "$TABLE_NAME" prerouting)"
grep -Eq '@manual_blocklist_v4 counter packets [1-9][0-9]* bytes' <<< "$PREROUTING" \
  || fail "manual IPv4 drop counter did not increase"
grep -Eq '@manual_blocklist_v6 counter packets [1-9][0-9]* bytes' <<< "$PREROUTING" \
  || fail "manual IPv6 drop counter did not increase"

ip -n "$CLIENT_NS" address del 192.0.2.2/24 dev "$CLIENT_LINK"
ip -n "$CLIENT_NS" address add 192.0.2.130/24 dev "$CLIENT_LINK"
tcp_connect 192.0.2.1 80 || fail "manual subnet blocked an address outside its prefix"
ip -n "$CLIENT_NS" address del 192.0.2.130/24 dev "$CLIENT_LINK"
if tcp_connect 198.51.100.1 80; then
  fail "overlapping manual/scanner blocklist source reached an allowed TCP service"
fi
SCANNER_SET="$(ip netns exec "$SERVER_NS" nft list set inet "$TABLE_NAME" scanner_port4)"
if [[ "$SCANNER_SET" == *'198.51.100.2'* ]]; then
  fail "manual block was logged as scanner activity"
fi
ip netns exec "$SERVER_NS" nft delete element inet "$TABLE_NAME" manual_blocklist_v4 '{ 198.51.100.2 }'
if tcp_connect 198.51.100.1 80; then
  fail "scanner blocklist source reached an allowed TCP service"
fi
PREROUTING="$(ip netns exec "$SERVER_NS" nft list chain inet "$TABLE_NAME" prerouting)"
grep -Eq '@scanner_blocklist_v4 counter packets [1-9][0-9]* bytes' <<< "$PREROUTING" \
  || fail "scanner blocklist drop counter did not increase"

nft() { ip netns exec "$SERVER_NS" nft "$@"; }
capture_rollback
printf 'invalid nft input\n' >> "$ROLLBACK_FILE"
if restore_rollback >/dev/null 2>&1; then fail "invalid rollback was accepted"; fi
MANUAL_SET="$(nft list set inet "$TABLE_NAME" manual_blocklist_v4)"
[[ "$MANUAL_SET" == *'192.0.2.0/25'* ]] \
  || fail "failed rollback removed the active rules"
sed -i '$d' "$ROLLBACK_FILE"
nft delete table inet "$TABLE_NAME"
restore_rollback
MANUAL_SET="$(nft list set inet "$TABLE_NAME" manual_blocklist_v4)"
[[ "$MANUAL_SET" == *'192.0.2.0/25'* ]] \
  || fail "rollback did not restore the previous rules"

echo "FIREWALL NETNS: OK"
