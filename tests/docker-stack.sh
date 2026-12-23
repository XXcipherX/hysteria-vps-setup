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

check_stack() (
  [[ "${HVS_STACK_EPHEMERAL:-0}" == 1 && "$EUID" == 0 ]] || fail "use a disposable Linux runner as root"
  container_id=""
  for name in wdtt csqtt csqtt25 mtproto-proxy mtproto-mask-caddy hysteria; do
    if docker container inspect "$name" >/dev/null 2>&1; then fail "unexpected container $name"; fi
  done
  if nft list table inet hysteria_vps_filter >/dev/null 2>&1 || ip link show csqtt1 >/dev/null 2>&1; then
    fail "expected an empty runner"
  fi
  cleanup() {
    local status="$?"
    nft delete table inet hysteria_vps_filter 2>/dev/null || true
    ip netns del hvs-peer 2>/dev/null || true
    if (( status != 0 )); then
      docker ps -a
      ss -lntu
      for name in wdtt csqtt mtproto-proxy mtproto-mask-caddy; do
        docker logs --tail 20 "$name" >&2 || true
      done
    fi
    docker rm -fv wdtt csqtt >/dev/null 2>&1 || true
    systemctl stop mtproto-proxy.service || true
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
  # Use the actual Compose deployment. Only external ACME issuance is replaced.
  local mt="$ROOT/.ci-mtproto" domain=mask.example.test cert_dir
  cert_dir="/opt/mtproto-proxy/caddy/ssl/mtproto-mask/$domain"
  install -m 0755 "$mt/test/installer-e2e/fake-certbot" /usr/local/bin/certbot
  deploy_proxy() {
    REPO_RAW_URL="file://$mt" TLS_DOMAIN="$domain" PUBLIC_IP=127.0.0.1 \
      MASK_SET_PUBLIC_IP=0 CHECK_PQ_DOMAIN=false AUTO_IMAGE_CPU_VARIANT=false \
      ENABLE_SYNFIX=true ENABLE_WEB=true WEB_DOMAIN=web.example.test \
      bash "$mt/deploy/install_docker_compose.sh" >"$TMP_ROOT/mt-install.log" || {
        tail -n 40 "$TMP_ROOT/mt-install.log" >&2
        fail "MTProto deployment failed"
      }
    test -s "$cert_dir/cert.pem"
  }
  deploy_proxy
  sysctl -w net.ipv4.ip_forward=1
  # The host-network services run public server binaries with disposable data.
  docker run -d --name wdtt --network host --restart unless-stopped \
    --device /dev/net/tun --cap-add NET_ADMIN \
    --entrypoint /usr/local/bin/wdtt-server ghcr.io/xxcipherx/wdtt-server:latest \
    -listen=0.0.0.0:56000 -wg-port=56001 -config-dir=/etc/wdtt \
    -password="$(openssl rand -hex 14)" -dns=1.1.1.1,1.0.0.1
  docker run -d --name csqtt --network host --restart unless-stopped \
    --device /dev/net/tun --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW \
    -e CSQTT_WEB_USER=admin -e CSQTT_WEB_PASS="$(openssl rand -hex 24)" \
    -e CSQTT_FEC=safe -e CSQTT_SERVICE_MANAGER=docker \
    ghcr.io/xxcipherx/csqtt-server:2.1.9 \
    --config-dir /etc/csqtt --listen 0.0.0.0:46000 --web-port 46002
  # Use an ephemeral instance with the external installer's bridge and port bindings.
  container_id="$(docker run -d --name csqtt25 --restart unless-stopped --network bridge \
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
  [[ "$(docker exec csqtt /usr/local/bin/csqtt --version)" == "csqtt 2.1.9" ]]
  ip link show wdtt0
  for port in 56000 56001 46000; do ss -H -lun "sport = :$port" | grep . >/dev/null; done
  ip -4 addr show csqtt1 | grep -F '10.66.67.1/24' >/dev/null

  # Check the profile against a shared host minimum and an independent change.
  install -d -m 0700 /opt/csqtt-docker
  printf '%s\n' 'CSQTT_PEER_PORT=46000' 'CSQTT_WEB_PORT=46002' > /opt/csqtt-docker/.env
  HVS_UDP_BUFFER_BYTES=16777216 bash "$ROOT/scripts/optimize.sh" apply
  [[ "$(sysctl -n net.core.rmem_max)" == 33554432 ]]
  HVS_UDP_BUFFER_BYTES=67108864 bash "$ROOT/scripts/optimize.sh" apply
  [[ "$(sysctl -n net.core.rmem_max)" == 67108864 ]]
  sysctl -w net.core.wmem_max=50331648
  bash "$ROOT/scripts/optimize.sh" delete
  [[ "$(sysctl -n net.core.wmem_max)" == 50331648 ]]
  (( $(sysctl -n net.core.rmem_max) >= 33554432 ))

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
    # Simulate boot with forwarding already enabled before Docker.
    [[ "$(sysctl -n net.ipv4.ip_forward)" == 1 && ! -e "$SERVICE_FILE" ]]
    install -d -m 0700 "$STATE_DIR"
    generate_ruleset "$TMP_ROOT/host.nft" "$TABLE_NAME" 1
    iptables -w 10 -P FORWARD ACCEPT
    persist_firewall "$TMP_ROOT/host.nft"
    iptables -S FORWARD | grep -Fx -- '-P FORWARD DROP'
    persist_firewall "$TMP_ROOT/host.nft"
    iptables -w 10 -P FORWARD ACCEPT
    systemctl restart hysteria-vps-firewall.service
    iptables -S FORWARD | grep -Fx -- '-P FORWARD DROP'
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
  exercise_stack() {
    local name port
    for name in wdtt csqtt csqtt25 mtproto-proxy mtproto-mask-caddy mtproto-web-relay; do
      [[ "$(docker inspect -f '{{.State.Running}}' "$name")" == true ]] || fail "$name stopped"
    done
    for port in 46002 46012; do
      curl --noproxy '*' -ksS --retry 8 --retry-connrefused --max-time 5 "https://127.0.0.1:$port/" >/dev/null
    done
    [[ "$(curl -sS --noproxy '*' --resolve "$domain:443:127.0.0.1" --cacert "$cert_dir/cert.pem" \
      --max-time 10 -o /dev/null -w '%{http_code}' "https://$domain/")" == 404 ]]
    HVS_E2E_SERVER_PORT=443 HVS_E2E_DOMAIN="$domain" HVS_E2E_CERT_DIR="$cert_dir" \
      bash "$ROOT/tests/hysteria-v2-e2e.sh"
    ip link show wdtt0
    ip link show csqtt1
    docker exec csqtt25 ip link show csqtt1
    for port in 56000 56001 46000; do ss -H -lun "sport = :$port" | grep . >/dev/null; done
  }
  exercise_stack
  # The proxy must recognize its own listeners during an update, while the
  # host firewall and the other applications keep their sockets and rules.
  deploy_proxy
  nft list chain inet hysteria_vps_filter published_udp >/dev/null
  docker restart csqtt25 csqtt wdtt
  systemctl restart mtproto-synfix
  systemctl restart hysteria-vps-firewall.service
  exercise_stack
  HVS_STATE_DIR="$TMP_ROOT/state" HVS_CONF_DIR="$TMP_ROOT/conf" bash "$ROOT/scripts/firewall.sh" delete
  iptables -S FORWARD | grep -Fx -- '-P FORWARD ACCEPT'
  pass "five services share the host and survive restart"
)

check_stack
