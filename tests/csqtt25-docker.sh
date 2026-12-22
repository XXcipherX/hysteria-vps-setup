#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

fail() {
  echo "SMOKE FAIL: $*" >&2
  exit 1
}

pass() {
  echo "SMOKE OK: $*"
}

check_csqtt25_docker() (
  [[ "${CSQTT25_TEST_EPHEMERAL:-0}" == 1 && "$EUID" == 0 ]] || fail "use a disposable Linux runner as root"
  container_id=""
  listener_pid=""
  if docker container inspect csqtt25 >/dev/null 2>&1; then
    fail "a CSQTT 2.5.0 container already exists"
  fi

  if nft list table inet hysteria_vps_filter >/dev/null 2>&1 || ip link show csqtt1 >/dev/null 2>&1; then
    fail "expected an empty runner"
  fi
  cleanup() {
    local status="$?"
    nft delete table inet hysteria_vps_filter 2>/dev/null || true
    ip netns del hvs-peer 2>/dev/null || true
    ip link del csqtt1 2>/dev/null || true
    if [[ -n "$listener_pid" ]]; then kill "$listener_pid" || true; fi
    if [[ -n "$container_id" ]]; then
      if (( status != 0 )); then docker logs --tail 80 "$container_id" >&2 || true; fi
      docker rm -fv "$container_id" >/dev/null || true
    fi
  }
  trap cleanup EXIT

  if [[ ! -c /dev/net/tun ]]; then
    modprobe tun || true
    install -d -m 0755 /dev/net
    [[ -c /dev/net/tun ]] || mknod /dev/net/tun c 10 200
  fi
  # Hold the legacy host TUN name, address and the other applications' sockets.
  ip link add csqtt1 type dummy
  ip addr add 10.66.67.1/24 dev csqtt1
  ip link set csqtt1 up
  python3 - "$TMP_ROOT/ready" <<'PY' &
import pathlib, signal, socket, sys
sockets = []
for kind, ports in [(socket.SOCK_DGRAM, [56000, 56001, 46000]), (socket.SOCK_STREAM, [80, 443, 46002])]:
    for port in ports:
        sock = socket.socket(socket.AF_INET, kind)
        sock.bind(("0.0.0.0", port))
        if kind == socket.SOCK_STREAM:
            sock.listen()
        sockets.append(sock)
pathlib.Path(sys.argv[1]).touch()
signal.pause()
PY
  listener_pid=$!
  for _ in {1..30}; do [[ -f "$TMP_ROOT/ready" ]] && break; sleep 0.1; done
  [[ -f "$TMP_ROOT/ready" ]] || fail "legacy socket simulation failed"
  # Use an ephemeral instance with the external installer's bridge and port bindings.
  container_id="$(docker run -d --name csqtt25 --network bridge \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --security-opt no-new-privileges \
    --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 \
    -p 0.0.0.0:46010:46010/udp -p 127.0.0.1:46012:46012/tcp \
    -e CSQTT_PUBLIC_IP=203.0.113.10 -e CSQTT_WEB_USER=admin -e CSQTT_WEB_PASS="$(openssl rand -hex 24)" \
    -e CSQTT_SECURE_COOKIE=true -e CSQTT_SERVICE_MANAGER=docker \
    ghcr.io/xxcipherx/csqtt-server:2.5.0 --config-dir /etc/csqtt --listen 0.0.0.0:46010 --web-port 46012)"
  for _ in {1..60}; do
    if docker exec csqtt25 ip -4 addr show csqtt1 2>/dev/null | grep -F '10.66.67.1/24' >/dev/null &&
       docker exec csqtt25 ss -H -lun 'sport = :46010' | grep . >/dev/null; then
      break
    fi
    sleep 1
  done
  docker exec csqtt25 ip -4 addr show csqtt1 | grep -F '10.66.67.1/24' >/dev/null
  docker exec csqtt25 ss -H -lun 'sport = :46010' | grep . >/dev/null
  [[ "$(docker port csqtt25 46010/udp)" == 0.0.0.0:46010 ]] || fail "wrong UDP publication"
  [[ "$(docker port csqtt25 46012/tcp)" == 127.0.0.1:46012 ]] || fail "panel is not loopback-only"
  pid="$(docker inspect -f '{{.State.Pid}}' csqtt25)"
  [[ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/self/ns/net)" ]] || fail "container shares the host network namespace"
  [[ "$(docker exec csqtt25 /usr/local/bin/csqtt --version)" == "csqtt 2.5.0" ]] || fail "wrong CSQTT version"
  kill -0 "$listener_pid"
  ip -4 addr show csqtt1 | grep -F '10.66.67.1/24' >/dev/null

  # Exercise Docker DNAT with Hysteria's restrictive UDP 443 policy active.
  (
    HVS_STATE_DIR="$TMP_ROOT/state"
    HVS_CONF_DIR="$TMP_ROOT/conf"
    HVS_UDP_RATE=1 HVS_UDP_BURST=4
    HVS_WHITELIST=203.0.113.1
    cd "$ROOT"
    source scripts/firewall.sh
    configure_stack_ports
    validate_settings
    collect_whitelist
    collect_blocklist
    collect_manual_blocklist
    generate_ruleset "$TMP_ROOT/host.nft"
    nft -f "$TMP_ROOT/host.nft"
  )
  ip netns add hvs-peer
  ip link add hvs-host type veth peer name hvs-client netns hvs-peer
  ip addr add 192.0.2.1/24 dev hvs-host
  ip link set hvs-host up
  ip -n hvs-peer addr add 192.0.2.2/24 dev hvs-client
  ip -n hvs-peer link set hvs-client up
  docker exec csqtt25 iptables -I INPUT -s 192.0.2.2 -p udp --dport 46010
  ip netns exec hvs-peer python3 - <<'PY'
import socket
for port in range(41000, 41012):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("192.0.2.2", port))
        sock.sendto(b"probe", ("192.0.2.1", 46010))
for port in (80, 443, 46002):
    socket.create_connection(("192.0.2.1", port), timeout=2).close()
with socket.socket() as sock:
    sock.settimeout(1)
    assert sock.connect_ex(("192.0.2.1", 46012)) != 0
PY
  docker exec csqtt25 iptables -nvxL INPUT | awk '/192\.0\.2\.2/ && /dpt:46010/ && $1 > 0 && $1 < 12 {ok=1} END {exit !ok}'
  nft list chain inet hysteria_vps_filter published_udp | grep -Eq 'counter packets [1-9][0-9]* .* drop'
  curl --noproxy '*' -ksS --max-time 5 https://127.0.0.1:46012/ >/dev/null
  HVS_E2E_SERVER_PORT=443 bash "$ROOT/tests/hysteria-v2-e2e.sh"
  kill -0 "$listener_pid"
  docker exec csqtt25 ip link show csqtt1 >/dev/null
  pass "Hysteria and CSQTT 2.5.0 coexistence"
)

check_csqtt25_docker
