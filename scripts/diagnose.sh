#!/usr/bin/env bash

set -uo pipefail

INSTALL_DIR="${HVS_INSTALL_DIR:-/opt/hysteria-vps-setup}"
STATE_DIR="${HVS_STATE_DIR:-/var/lib/hysteria-vps-setup}"
COMPOSE_FILE="$INSTALL_DIR/docker-compose.yml"
HYSTERIA_CONFIG="$INSTALL_DIR/hysteria/config.yaml"
CLIENT_CONFIG="$STATE_DIR/client.yaml"
CLIENT_URI_FILE="$STATE_DIR/client.uri"
FIREWALL_TABLE="${HVS_FIREWALL_TABLE:-hysteria_vps_filter}"
FIREWALL_BLOCKLIST_SET="scanner_blocklist_v4"
FIREWALL_SCANNER_LOG_TAG="[scanners-activity]"
FIREWALL_NFT_FILE="${HVS_CONF_DIR:-/etc/hysteria-vps-setup}/firewall.nft"
FIREWALL_SERVICE="hysteria-vps-firewall.service"
FIREWALL_SAFETY_UNIT="hysteria-vps-fw-safety"
OPTIMIZE_STATE="$STATE_DIR/optimize.state"
INSTALL_STATE="$STATE_DIR/install.env"

OK=0
WARN=0
FAIL=0
JSON=0

for arg in "$@"; do
  case "$arg" in
    --json) JSON=1 ;;
    -h|--help)
      echo "Usage: $0 [--json]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 1
      ;;
  esac
done

json_escape() {
  local value="${1//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//$'\n'/ }"
  printf '%s' "$value"
}

status_line() {
  local state="$1"
  shift
  case "$state" in
    OK) OK=$((OK + 1)); [[ "$JSON" == "0" ]] && printf '  [OK]   %s\n' "$*" ;;
    WARN) WARN=$((WARN + 1)); [[ "$JSON" == "0" ]] && printf '  [WARN] %s\n' "$*" ;;
    FAIL) FAIL=$((FAIL + 1)); [[ "$JSON" == "0" ]] && printf '  [FAIL] %s\n' "$*" ;;
    INFO) [[ "$JSON" == "0" ]] && printf '  [INFO] %s\n' "$*" ;;
  esac
  return 0
}

have_cmd() {
  command -v "$1" >/dev/null 2>&1
}

state_value() {
  local key="$1" file="$2"
  [[ -f "$file" && ! -L "$file" ]] || return 0
  awk -F= -v key="$key" '$1 == key { print substr($0, index($0, "=") + 1); exit }' "$file" 2>/dev/null
}

# shellcheck source=scripts/stack-ports.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/stack-ports.sh"
STACK_PORTS_OK=1
load_stack_ports "$(state_value ssh_port "$STATE_DIR/firewall.state")" || STACK_PORTS_OK=0

csqtt25_peer_published() {
  [[ "$(docker port csqtt25 "$CSQTT25_PEER_PORT/udp" 2>/dev/null)" == "0.0.0.0:$CSQTT25_PEER_PORT" ]]
}

csqtt25_panel_local() {
  [[ "$(docker port csqtt25 "$CSQTT25_WEB_PORT/tcp" 2>/dev/null)" == "127.0.0.1:$CSQTT25_WEB_PORT" ]] &&
    ! port_has_non_loopback_listener tcp "$CSQTT25_WEB_PORT"
}

sysctl_value() {
  sysctl -n "$1" 2>/dev/null || true
}

service_active() {
  have_cmd systemctl || return 2
  systemctl is-active --quiet "$1" 2>/dev/null
}

service_enabled() {
  have_cmd systemctl || return 2
  systemctl is-enabled --quiet "$1" 2>/dev/null
}

xanmod_active() {
  uname -r | grep -qi xanmod
}

firewall_whitelist_active() {
  [[ "$FIREWALL_RULES" == *'comment "hysteria-whitelist"'* ]]
}

firewall_scanner_logging_active() {
  [[ "$FIREWALL_RULES" == *"$FIREWALL_SCANNER_LOG_TAG"* ]]
}

firewall_safety_active() {
  have_cmd systemctl || return 2
  systemctl is-active --quiet "$FIREWALL_SAFETY_UNIT.timer" 2>/dev/null \
    || systemctl is-active --quiet "$FIREWALL_SAFETY_UNIT.service" 2>/dev/null
}

firewall_rules_saved() {
  [[ -f "$FIREWALL_NFT_FILE" && ! -L "$FIREWALL_NFT_FILE" && -r "$FIREWALL_NFT_FILE" ]]
}

container_running() {
  [[ "$(docker inspect --format '{{.State.Running}}' "$1" 2>/dev/null || true)" == "true" ]]
}

hysteria_version() {
  docker exec hysteria hysteria version 2>/dev/null |
    awk '/^Version:/ { sub(/^Version:[[:space:]]*/, ""); print; exit }' || true
}

listener_addresses() {
  local protocol="$1" port="$2"
  have_cmd ss || return 2
  if [[ "$protocol" == "tcp" ]]; then
    ss -H -ltn 2>/dev/null
  else
    ss -H -lun 2>/dev/null
  fi | awk -v port="$port" '
    {
      local_addr=$(NF-1)
      if (local_addr ~ ("(^|[.:])" port "$") || local_addr ~ ("\\]:" port "$")) {
        print local_addr
      }
    }
  '
}

port_listening() {
  local protocol="$1" port="$2"
  listener_addresses "$protocol" "$port" | grep -q .
}

port_has_non_loopback_listener() {
  local protocol="$1" port="$2" addr
  while IFS= read -r addr; do
    if [[ "$addr" =~ ^127\. || "$addr" =~ ^\[?::1\]?: || "$addr" == localhost:* ]]; then
      continue
    fi
    return 0
  done < <(listener_addresses "$protocol" "$port")
  return 1
}

check_files() {
  local mode

  [[ "$JSON" == "0" ]] && echo "Files"
  if [[ -d "$INSTALL_DIR" ]]; then
    status_line OK "install dir exists: $INSTALL_DIR"
  else
    status_line FAIL "install dir missing: $INSTALL_DIR"
  fi
  if [[ -f "$COMPOSE_FILE" ]]; then
    status_line OK "Compose file exists"
  else
    status_line FAIL "Compose file missing: $COMPOSE_FILE"
  fi
  if [[ -f "$HYSTERIA_CONFIG" ]]; then
    status_line OK "Hysteria config exists"
  else
    status_line FAIL "Hysteria config missing: $HYSTERIA_CONFIG"
  fi
  if [[ -f "$HYSTERIA_CONFIG" ]]; then
    mode="$(stat -c '%a' "$HYSTERIA_CONFIG" 2>/dev/null || true)"
    if [[ "$mode" == "600" ]]; then
      status_line OK "Hysteria config mode is 0600"
    else
      status_line WARN "Hysteria config mode is $mode, expected 600"
    fi
  fi
  if [[ -f "$CLIENT_CONFIG" ]]; then
    status_line OK "Client config exists"
    mode="$(stat -c '%a' "$CLIENT_CONFIG" 2>/dev/null || true)"
    if [[ "$mode" == "600" ]]; then
      status_line OK "Client config mode is 0600"
    else
      status_line WARN "Client config mode is $mode, expected 600"
    fi
  else
    status_line FAIL "Client config missing: $CLIENT_CONFIG"
  fi
  if [[ -f "$CLIENT_URI_FILE" && -s "$CLIENT_URI_FILE" ]]; then
    status_line OK "Client URI exists"
    mode="$(stat -c '%a' "$CLIENT_URI_FILE" 2>/dev/null || true)"
    if [[ "$mode" == "600" ]]; then
      status_line OK "Client URI mode is 0600"
    else
      status_line WARN "Client URI mode is $mode, expected 600"
    fi
  else
    status_line FAIL "Client URI missing or empty: $CLIENT_URI_FILE"
  fi
  if [[ -f "$INSTALL_STATE" ]]; then
    status_line OK "Install state exists"
  else
    status_line WARN "Install state missing: $INSTALL_STATE"
  fi
}

check_docker() {
  local version
  [[ "$JSON" == "0" ]] && echo "Docker"
  if ! have_cmd docker; then
    status_line FAIL "docker command is missing"
    return
  fi
  if ! docker info >/dev/null 2>&1; then
    status_line FAIL "docker is installed, but daemon/socket is not reachable"
    return
  fi
  status_line OK "docker daemon is reachable"

  if docker compose version >/dev/null 2>&1; then
    status_line OK "Docker Compose is available"
    if [[ -f "$COMPOSE_FILE" ]] && docker compose -f "$COMPOSE_FILE" config -q >/dev/null 2>&1; then
      status_line OK "Compose configuration is valid"
    else
      status_line FAIL "Compose configuration is invalid or missing"
    fi
  else
    status_line FAIL "Docker Compose plugin is missing"
  fi

  if container_running hysteria; then
    status_line OK "container hysteria is running"
  else
    status_line FAIL "container hysteria is not running"
  fi

  if container_running mtproto-proxy; then
    status_line OK "container mtproto-proxy is running"
  else
    status_line FAIL "container mtproto-proxy is not running"
  fi

  if container_running mtproto-mask-caddy; then
    status_line OK "container mtproto-mask-caddy is running"
  else
    status_line FAIL "container mtproto-mask-caddy is not running"
  fi

  if container_running wdtt; then
    status_line OK "container wdtt is running"
  else
    status_line FAIL "container wdtt is not running"
  fi

  if container_running csqtt; then
    status_line OK "container csqtt is running"
  else
    status_line FAIL "container csqtt is not running"
  fi

  if (( ! STACK_PORTS_OK )); then
    status_line FAIL "Invalid or conflicting stack ports"
  elif ! container_running csqtt25; then
    status_line FAIL "container csqtt25 is not running"
  else
    if csqtt25_peer_published; then
      status_line OK "CSQTT 2.5.0 publishes $CSQTT25_PEER_PORT/udp over IPv4"
    else
      status_line FAIL "Missing CSQTT 2.5.0 peer publication"
    fi
    if csqtt25_panel_local; then
      status_line OK "CSQTT 2.5.0 panel is local on 127.0.0.1:$CSQTT25_WEB_PORT"
    else
      status_line FAIL "CSQTT 2.5.0 panel publication is missing or not loopback-only"
    fi
  fi

  version="$(hysteria_version)"
  [[ -n "$version" ]] && status_line INFO "$version"
}

check_config_validation() {
  [[ "$JSON" == "0" ]] && echo "Configuration"

  if [[ -f "$HYSTERIA_CONFIG" && -f "$CLIENT_CONFIG" ]]; then
    if have_cmd python3 && python3 -c 'import yaml' >/dev/null 2>&1; then
      if python3 - "$HYSTERIA_CONFIG" "$CLIENT_CONFIG" >/dev/null 2>&1 <<'PY'
import sys
import yaml

with open(sys.argv[1], encoding="utf-8") as stream:
    server = yaml.safe_load(stream)
with open(sys.argv[2], encoding="utf-8") as stream:
    client = yaml.safe_load(stream)

assert isinstance(server, dict)
assert isinstance(client, dict)
assert server.get("listen") == ":443"
assert server.get("tls") == {
    "cert": "/etc/hysteria/tls/cert.pem",
    "key": "/etc/hysteria/tls/key.pem",
}
assert "acme" not in server
assert server.get("auth", {}).get("type") == "password"
assert server.get("auth", {}).get("password")
assert "masquerade" not in server
assert client.get("auth") == server["auth"]["password"]
assert client.get("server", "").endswith(":443")
assert client.get("tls", {}).get("sni")
PY
      then
        status_line OK "Server and client YAML parse and agree on authentication"
      else
        status_line FAIL "Server or client YAML is invalid, incomplete, or inconsistent"
      fi
    else
      status_line INFO "python3-yaml is unavailable; skipped local YAML parsing"
    fi
  fi

}

check_ports() {
  [[ "$JSON" == "0" ]] && echo "Listeners"
  if ! have_cmd ss; then
    status_line WARN "ss command is missing; cannot inspect listeners"
    return
  fi

  if port_has_non_loopback_listener udp 443; then
    status_line OK "443/udp is publicly listening for Hysteria 2"
  elif port_listening udp 443; then
    status_line FAIL "443/udp is loopback-only"
  else
    status_line FAIL "443/udp is not listening"
  fi

  if port_has_non_loopback_listener tcp 443; then
    status_line OK "443/tcp is publicly listening for MTProto"
  elif port_listening tcp 443; then
    status_line FAIL "443/tcp is loopback-only"
  else
    status_line FAIL "443/tcp is not listening"
  fi

  if port_has_non_loopback_listener tcp 80; then
    status_line OK "80/tcp is publicly listening for MTProto Caddy ACME"
  elif port_listening tcp 80; then
    status_line WARN "80/tcp is listening only on loopback"
  else
    status_line WARN "80/tcp is not listening; MTProto Caddy certificate renewal may fail"
  fi

  if port_has_non_loopback_listener udp "$WDTT_PORT"; then
    status_line OK "$WDTT_PORT/udp is publicly listening for WDTT"
  elif port_listening udp "$WDTT_PORT"; then
    status_line FAIL "$WDTT_PORT/udp is loopback-only"
  else
    status_line FAIL "$WDTT_PORT/udp is not listening"
  fi

  if port_has_non_loopback_listener udp "$CSQTT_PEER_PORT"; then
    status_line OK "$CSQTT_PEER_PORT/udp is publicly listening for CSQTT"
  elif port_listening udp "$CSQTT_PEER_PORT"; then
    status_line FAIL "$CSQTT_PEER_PORT/udp is loopback-only"
  else
    status_line FAIL "$CSQTT_PEER_PORT/udp is not listening"
  fi

  if port_has_non_loopback_listener tcp "$CSQTT_WEB_PORT"; then
    status_line OK "$CSQTT_WEB_PORT/tcp is publicly listening for the CSQTT web panel"
  elif port_listening tcp "$CSQTT_WEB_PORT"; then
    status_line FAIL "$CSQTT_WEB_PORT/tcp is loopback-only"
  else
    status_line FAIL "$CSQTT_WEB_PORT/tcp is not listening"
  fi
}

check_dns() {
  local domain
  [[ "$JSON" == "0" ]] && echo "DNS"
  domain="$(state_value domain "$INSTALL_STATE")"
  if [[ -z "$domain" ]]; then
    status_line WARN "installed domain is not recorded"
  elif getent ahosts "$domain" >/dev/null 2>&1; then
    status_line OK "$domain resolves"
  else
    status_line FAIL "$domain does not resolve"
  fi
}

check_firewall() {
  local expected firewall_active=0 firewall_enabled=0
  [[ "$JSON" == "0" ]] && echo "Firewall"
  expected="$(state_value firewall_enabled "$INSTALL_STATE")"

  [[ -n "$FIREWALL_RULES" ]] && firewall_active=1
  service_enabled "$FIREWALL_SERVICE" && firewall_enabled=1

  if ! have_cmd nft; then
    status_line WARN "nft command is missing; firewall table cannot be inspected"
  elif ((firewall_active)); then
    status_line OK "nft table inet $FIREWALL_TABLE is active"
    if iptables -w 10 -S FORWARD 2>/dev/null | grep -Fx -- '-P FORWARD DROP' >/dev/null; then
      status_line OK "IPv4 FORWARD policy is DROP"
    else
      status_line WARN "IPv4 FORWARD policy is not DROP or could not be read"
    fi
    if firewall_whitelist_active; then
      status_line INFO "Hysteria UDP 443 accepts only whitelist sources. TCP ports have separate rules."
    elif [[ "$FIREWALL_RULES" == *'saddr @whitelist_v4 accept'* ]]; then
      status_line WARN "Legacy trusted-IP rules. Run firewall.sh apply with the desired HVS_WHITELIST."
    else
      status_line INFO "Hysteria UDP 443 source whitelist is disabled"
    fi
    if nft list set inet "$FIREWALL_TABLE" "$FIREWALL_BLOCKLIST_SET" >/dev/null 2>&1; then
      status_line OK "scanner IPv4 blocklist is active"
    else
      status_line WARN "scanner IPv4 blocklist is missing from the active firewall"
    fi
    if firewall_scanner_logging_active; then
      status_line OK "scanner activity logging is active"
    else
      status_line WARN "scanner activity logging is missing from the active firewall"
    fi
  elif ((firewall_enabled)) || [[ "$expected" == "y" ]]; then
    status_line FAIL "nft table inet $FIREWALL_TABLE is missing although firewall persistence was requested"
  else
    status_line INFO "installer firewall is not active"
  fi

  if ! have_cmd systemctl; then
    status_line WARN "systemctl command is missing; firewall boot persistence cannot be verified"
  elif ((firewall_enabled)); then
    status_line OK "$FIREWALL_SERVICE is enabled for boot"
    if systemctl is-failed --quiet "$FIREWALL_SERVICE"; then
      status_line FAIL "$FIREWALL_SERVICE failed to load the persistent firewall"
    elif ! service_active "$FIREWALL_SERVICE"; then
      status_line FAIL "$FIREWALL_SERVICE is enabled but not active"
    fi
    if firewall_rules_saved; then
      status_line OK "persistent firewall rules are saved"
    else
      status_line FAIL "persistent firewall rules are missing or unreadable: $FIREWALL_NFT_FILE"
    fi
  elif [[ "$expected" == "y" ]]; then
    status_line FAIL "firewall persistence was requested but is not enabled"
  else
    status_line INFO "firewall service is not enabled"
  fi

  if have_cmd systemctl; then
    if firewall_safety_active; then
      status_line FAIL "firewall safety rollback is still active"
    else
      status_line OK "firewall safety rollback is inactive"
    fi
  fi
}

check_saved_tunable() {
  local key="$1" state_key="$2" actual expected
  actual="$(sysctl_value "$key")"
  expected="$(state_value "$state_key" "$OPTIMIZE_STATE")"
  status_line INFO "$key=${actual:-n/a}"
  if [[ -n "$expected" ]]; then
    if [[ "$actual" == "$expected" ]]; then
      status_line OK "$key matches the saved profile"
    else
      status_line WARN "$key is ${actual:-n/a}, optimize profile expects $expected"
    fi
  fi
}

check_network_tuning() {
  local actual_rmem actual_wmem expected
  [[ "$JSON" == "0" ]] && echo "Network tuning"
  if xanmod_active; then
    status_line OK "XanMod kernel is active: $(uname -r)"
  else
    status_line INFO "kernel=$(uname -r)"
  fi
  actual_rmem="$(sysctl_value net.core.rmem_max)"
  actual_wmem="$(sysctl_value net.core.wmem_max)"
  expected="$(state_value udp_buffer_bytes "$OPTIMIZE_STATE")"

  status_line INFO "net.core.rmem_max=${actual_rmem:-n/a}"
  status_line INFO "net.core.wmem_max=${actual_wmem:-n/a}"
  if [[ -n "$expected" ]]; then
    if [[ "$actual_rmem" == "$expected" && "$actual_wmem" == "$expected" ]]; then
      status_line OK "UDP buffers match the saved profile"
    else
      status_line WARN "UDP buffers differ from the saved profile ($expected)"
    fi
  elif [[ "$actual_rmem" =~ ^[0-9]+$ && "$actual_wmem" =~ ^[0-9]+$ ]] \
    && (( actual_rmem >= 16777216 && actual_wmem >= 16777216 )); then
    status_line OK "UDP buffers meet the 16 MiB recommendation"
  else
    status_line INFO "recommended UDP buffer profile is not applied"
  fi
  check_saved_tunable net.core.netdev_max_backlog netdev_max_backlog
  check_saved_tunable net.core.netdev_budget netdev_budget
  check_saved_tunable net.core.optmem_max optmem_max
  check_saved_tunable net.ipv4.udp_rmem_min udp_min_bytes
  check_saved_tunable net.ipv4.udp_wmem_min udp_min_bytes
}

bool_command() {
  if "$@" >/dev/null 2>&1; then
    printf true
  else
    printf false
  fi
}

emit_json() {
  local domain version rmem wmem netdev_backlog netdev_budget optmem udp_rmem_min udp_wmem_min
  domain="$(state_value domain "$INSTALL_STATE")"
  version="$(hysteria_version)"
  rmem="$(sysctl_value net.core.rmem_max)"
  wmem="$(sysctl_value net.core.wmem_max)"
  netdev_backlog="$(sysctl_value net.core.netdev_max_backlog)"
  netdev_budget="$(sysctl_value net.core.netdev_budget)"
  optmem="$(sysctl_value net.core.optmem_max)"
  udp_rmem_min="$(sysctl_value net.ipv4.udp_rmem_min)"
  udp_wmem_min="$(sysctl_value net.ipv4.udp_wmem_min)"

  printf '{'
  printf '"install_dir":"%s",' "$(json_escape "$INSTALL_DIR")"
  printf '"domain":"%s",' "$(json_escape "$domain")"
  printf '"hysteria_version":"%s",' "$(json_escape "$version")"
  printf '"compose_file":%s,' "$(bool_command test -f "$COMPOSE_FILE")"
  printf '"hysteria_config":%s,' "$(bool_command test -f "$HYSTERIA_CONFIG")"
  printf '"client_config":%s,' "$(bool_command test -f "$CLIENT_CONFIG")"
  printf '"client_uri":%s,' "$(bool_command test -s "$CLIENT_URI_FILE")"
  printf '"install_state":%s,' "$(bool_command test -f "$INSTALL_STATE")"
  printf '"hysteria_running":%s,' "$(bool_command container_running hysteria)"
  printf '"mtproto_running":%s,' "$(bool_command container_running mtproto-proxy)"
  printf '"mtproto_caddy_running":%s,' "$(bool_command container_running mtproto-mask-caddy)"
  printf '"wdtt_running":%s,' "$(bool_command container_running wdtt)"
  printf '"stack_ports_valid":%s,' "$(bool_command test "$STACK_PORTS_OK" = 1)"
  printf '"csqtt25_running":%s,' "$(bool_command container_running csqtt25)"
  printf '"csqtt25_udp_published":%s,' "$(bool_command csqtt25_peer_published)"
  printf '"csqtt25_panel_local":%s,' "$(bool_command csqtt25_panel_local)"
  printf '"csqtt_running":%s,' "$(bool_command container_running csqtt)"
  printf '"udp_443_public":%s,' "$(bool_command port_has_non_loopback_listener udp 443)"
  printf '"tcp_443_public":%s,' "$(bool_command port_has_non_loopback_listener tcp 443)"
  printf '"wdtt_udp_public":%s,' "$(bool_command port_has_non_loopback_listener udp "$WDTT_PORT")"
  printf '"csqtt_udp_public":%s,' "$(bool_command port_has_non_loopback_listener udp "$CSQTT_PEER_PORT")"
  printf '"csqtt_web_tcp_public":%s,' "$(bool_command port_has_non_loopback_listener tcp "$CSQTT_WEB_PORT")"
  printf '"firewall_active":%s,' "$(bool_command test -n "$FIREWALL_RULES")"
  printf '"firewall_hysteria_whitelist_active":%s,' "$(bool_command firewall_whitelist_active)"
  printf '"firewall_blocklist_active":%s,' "$(bool_command nft list set inet "$FIREWALL_TABLE" "$FIREWALL_BLOCKLIST_SET")"
  printf '"firewall_scanner_logging_active":%s,' "$(bool_command firewall_scanner_logging_active)"
  printf '"firewall_boot_enabled":%s,' "$(bool_command service_enabled "$FIREWALL_SERVICE")"
  printf '"firewall_rules_saved":%s,' "$(bool_command firewall_rules_saved)"
  printf '"firewall_safety_active":%s,' "$(bool_command firewall_safety_active)"
  printf '"xanmod_active":%s,' "$(bool_command xanmod_active)"
  printf '"rmem_max":"%s",' "$(json_escape "$rmem")"
  printf '"wmem_max":"%s",' "$(json_escape "$wmem")"
  printf '"netdev_max_backlog":"%s",' "$(json_escape "$netdev_backlog")"
  printf '"netdev_budget":"%s",' "$(json_escape "$netdev_budget")"
  printf '"optmem_max":"%s",' "$(json_escape "$optmem")"
  printf '"udp_rmem_min":"%s",' "$(json_escape "$udp_rmem_min")"
  printf '"udp_wmem_min":"%s",' "$(json_escape "$udp_wmem_min")"
  printf '"ok":%s,"warn":%s,"fail":%s}\n' "$OK" "$WARN" "$FAIL"
}

if [[ "$JSON" == "0" ]]; then
  echo "hysteria-vps-setup diagnostics"
  echo
fi

check_files
check_docker
check_config_validation
check_ports
check_dns
FIREWALL_RULES="$(nft -s list table inet "$FIREWALL_TABLE" 2>/dev/null || true)"
check_firewall
check_network_tuning

if [[ "$JSON" == "1" ]]; then
  emit_json
else
  echo
  printf 'Summary: OK=%d WARN=%d FAIL=%d\n' "$OK" "$WARN" "$FAIL"
fi

[[ "$FAIL" -eq 0 ]]
