#!/usr/bin/env bash
# Shared by the Hysteria installer, diagnostics and firewall.
# Read only numeric settings. Never source another project's credentials.
stack_value() {
  local file="$1" key="$2"
  [[ -f "$file" && ! -L "$file" ]] || return 0
  awk -F= -v key="$key" '$1 == key { print substr($0, length(key)+2); exit }' "$file"
}

saved_stack_port() {
  local key="$1" fallback="$2" value state_dir="${HVS_STATE_DIR:-/var/lib/hysteria-vps-setup}"
  value="$(stack_value "$state_dir/firewall.state" "$key")" || return 1
  if [[ -z "$value" ]]; then
    value="$(stack_value "$state_dir/install.env" "$key")" || return 1
  fi
  printf '%s\n' "${value:-$fallback}"
}

stack_port() {
  local file="$1" key="$2" previous="$3" fallback="$4" value
  value="$(stack_value "$file" "$key")" || return 1
  if [[ -z "$value" && -n "$previous" ]]; then
    saved_stack_port "$previous" "$fallback"
  else
    printf '%s\n' "${value:-$fallback}"
  fi
}

distinct_ports() {
  local protocol="$1" port seen=","
  shift
  for port in "$@"; do
    if ! [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
      printf 'Invalid %s port: %s\n' "$protocol" "$port" >&2
      return 1
    fi
    if [[ "$seen" == *",$port,"* ]]; then
      printf 'Conflicting %s port: %s\n' "$protocol" "$port" >&2
      return 1
    fi
    seen+="$port,"
  done
}

# Only inspect listener settings from the generated TOML, never credentials.
stack_private_tcp_ports() {
  local config="${HVS_MTPROTO_DIR:-/opt/mtproto-proxy}/config.toml"
  printf '%s\n' 46003 46004
  if [[ ! -f "$config" ]]; then
    printf '%s\n' 8443 8081 8444
    return
  fi
  awk '
    BEGIN { mask=8443; relay=8081; tls=8444 }
    { sub(/#.*/, ""); gsub(/[[:space:]"]/, "") }
    /^\[/ { section=$0; next }
    section=="[censorship]" && /^mask_port=/ { sub(/^mask_port=/, ""); mask=$0 }
    section=="[web]" && /^enabled=true$/ { web=1 }
    section=="[web]" && /^port=/ { sub(/^port=/, ""); relay=$0 }
    section=="[web]" && /^mask_backend=/ { sub(/^.*:/, ""); tls=$0 }
    END { print mask; if (web) { print relay; print tls } }
  ' "$config"
}

check_stack_tcp_ports() {
  distinct_ports TCP 80 443 "${PRIVATE_TCP_PORTS[@]}" "$CSQTT_WEB_PORT" "$CSQTT25_WEB_PORT" "$1"
}

load_stack_ports() {
  local wdtt=/opt/vkturn-vps-setup/.env legacy=/opt/csqtt-docker/.env current=/opt/csqtt25-docker/.env
  WDTT_PORT="${HVS_WDTT_PORT:-$(stack_port "$wdtt" WDTT_DTLS_PORT wdtt_port 56000)}"
  WDTT_WG_PORT="${HVS_WDTT_WG_PORT:-$(stack_port "$wdtt" WDTT_WG_PORT wdtt_wg_port 56001)}"
  CSQTT_PEER_PORT="${HVS_CSQTT_PEER_PORT:-$(stack_port "$legacy" CSQTT_PEER_PORT csqtt_peer_port 46000)}"
  CSQTT_WEB_PORT="${HVS_CSQTT_WEB_PORT:-$(stack_port "$legacy" CSQTT_WEB_PORT csqtt_web_port 46002)}"
  CSQTT25_PEER_PORT="${CSQTT25_PEER_PORT:-$(stack_port "$current" CSQTT25_PEER_PORT '' 46010)}"
  CSQTT25_WEB_PORT="${CSQTT25_WEB_PORT:-$(stack_port "$current" CSQTT25_WEB_PORT '' 46012)}"
  distinct_ports UDP 443 "$WDTT_PORT" "$WDTT_WG_PORT" "$CSQTT_PEER_PORT" "$CSQTT25_PEER_PORT" || return 1
  mapfile -t PRIVATE_TCP_PORTS < <(stack_private_tcp_ports)
  check_stack_tcp_ports "${1:-22}"
}
