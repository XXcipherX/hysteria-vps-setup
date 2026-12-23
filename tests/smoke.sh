#!/usr/bin/env bash

# shellcheck disable=SC2016 # Assertions intentionally match literal shell variables.
set -euo pipefail

report_failure() {
  local status="$1" line="$2" command="$3"
  printf 'SMOKE FAILED (exit %s) at line %s:\n  %s\n' "$status" "$line" "$command" >&2
  exit "$status"
}

trap 'report_failure "$?" "$LINENO" "$BASH_COMMAND"' ERR

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

cd "$REPO_ROOT"

bash -n vps-setup.sh scripts/*.sh tests/*.sh
grep -Fq 'if [[ "${BASH_SOURCE[0]}" == "$0" ]]' scripts/firewall.sh
grep -Fq 'FIREWALL NETNS: OK' tests/firewall-netns.sh

if ! command -v envsubst >/dev/null 2>&1; then
  echo "envsubst is missing; skipping template render smoke"
  exit 0
fi

export HYSTERIA_DOMAIN="example.com"
export HYSTERIA_PASSWORD="safe_password-123"
export HYSTERIA_IMAGE="tobyxdd/hysteria:v2"
export HYSTERIA_CERT_DIR="/opt/mtproto-proxy/caddy/ssl/mtproto-mask/example.com"

envsubst '${HYSTERIA_PASSWORD}' < templates_for_script/hysteria > "$TMP_DIR/config.yaml"
envsubst '${HYSTERIA_IMAGE} ${HYSTERIA_CERT_DIR}' \
  < templates_for_script/compose > "$TMP_DIR/docker-compose.yml"
envsubst '${HYSTERIA_DOMAIN} ${HYSTERIA_PASSWORD}' \
  < templates_for_script/client > "$TMP_DIR/client.yaml"

PYTHON_BIN="${PYTHON_BIN:-}"
if [[ -z "$PYTHON_BIN" ]]; then
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 \
      && "$candidate" -c 'import yaml' >/dev/null 2>&1; then
      PYTHON_BIN="$candidate"
      break
    fi
  done
fi

if [[ -n "$PYTHON_BIN" ]]; then
  "$PYTHON_BIN" - \
    "$TMP_DIR/config.yaml" \
    "$TMP_DIR/docker-compose.yml" \
    "$TMP_DIR/client.yaml" <<'PY'
import sys
import yaml

with open(sys.argv[1], encoding="utf-8") as stream:
    hysteria = yaml.safe_load(stream)
with open(sys.argv[2], encoding="utf-8") as stream:
    compose = yaml.safe_load(stream)
with open(sys.argv[3], encoding="utf-8") as stream:
    client = yaml.safe_load(stream)

assert hysteria["listen"] == ":443"
assert hysteria["tls"] == {
    "cert": "/etc/hysteria/tls/cert.pem",
    "key": "/etc/hysteria/tls/key.pem",
}
assert "acme" not in hysteria
assert hysteria["auth"] == {
    "type": "password",
    "password": "safe_password-123",
}
assert "obfs" not in hysteria
assert "masquerade" not in hysteria

services = compose["services"]
assert set(services) == {"hysteria"}
assert services["hysteria"]["image"] == "tobyxdd/hysteria:v2"
assert services["hysteria"]["network_mode"] == "host"
assert services["hysteria"]["volumes"][1] == {
    "type": "bind",
    "source": "/opt/mtproto-proxy/caddy/ssl/mtproto-mask/example.com",
    "target": "/etc/hysteria/tls",
    "read_only": True,
}

assert client == {
    "server": "example.com:443",
    "auth": "safe_password-123",
    "tls": {"sni": "example.com"},
}
PY
elif [[ -n "${YQ_BIN:-}" && -x "$YQ_BIN" ]]; then
  "$YQ_BIN" eval '.' "$TMP_DIR/config.yaml" >/dev/null
  "$YQ_BIN" eval '.' "$TMP_DIR/docker-compose.yml" >/dev/null
  "$YQ_BIN" eval '.' "$TMP_DIR/client.yaml" >/dev/null
elif command -v yq >/dev/null 2>&1; then
  yq eval '.' "$TMP_DIR/config.yaml" >/dev/null
  yq eval '.' "$TMP_DIR/docker-compose.yml" >/dev/null
  yq eval '.' "$TMP_DIR/client.yaml" >/dev/null
else
  echo "python with PyYAML and yq are missing; skipping YAML parse smoke"
fi

if grep -R '\${HYSTERIA_' "$TMP_DIR"; then
  echo "Unrendered Hysteria template variable found" >&2
  exit 1
fi
grep -Fq 'TABLE_NAME="hysteria_vps_filter"' scripts/firewall.sh
grep -Fq 'udp dport { $udp_ports } accept' scripts/firewall.sh
grep -Fq 'TCP_PORTS="${HVS_TCP_PORTS:-$(saved_setting tcp_ports 80,443,46002)}"' scripts/firewall.sh
grep -Fq 'UDP_PORTS="${HVS_UDP_PORTS:-$(saved_setting udp_ports 443,56000,46000)}"' scripts/firewall.sh
printf 'tcp_ports=80,443,49152\nudp_ports=443,49153,49154\n' > "$TMP_DIR/firewall.state"
HVS_STATE_DIR="$TMP_DIR" HVS_TCP_PORTS="" HVS_UDP_PORTS="" bash -c '
  set -- status
  source scripts/firewall.sh
  [[ "$TCP_PORTS" == "80,443,49152" && "$UDP_PORTS" == "443,49153,49154" ]]
'
grep -Fq 'iifname { "csqtt1", "wdtt0" } counter drop' scripts/firewall.sh
grep -Fq 'systemctl enable --now hysteria-vps-firewall.service' scripts/firewall.sh
grep -Fq 'UDP_RATE="${HVS_UDP_RATE:-$(saved_setting udp_rate 200)}"' scripts/firewall.sh
grep -Fq 'UDP_BURST="${HVS_UDP_BURST:-$(saved_setting udp_burst 400)}"' scripts/firewall.sh
grep -Fq 'ct state new meter udp4' scripts/firewall.sh
grep -Fq 'ct state new meter udp6' scripts/firewall.sh
grep -Fq 'udp dport { $udp_ports } ct state new drop' scripts/firewall.sh
grep -Fq 'meta nfproto ipv4 udp sport 67 udp dport 68 accept' scripts/firewall.sh
grep -Fq 'meta nfproto ipv6 udp sport 547 udp dport 546 accept' scripts/firewall.sh
grep -Fq 'tcp flags & (fin|syn|rst|ack) == syn ct state new meter svc4' scripts/firewall.sh
grep -Fq 'type filter hook prerouting priority raw; policy accept;' scripts/firewall.sh
grep -Fq 'type ipv4_addr . inet_proto . inet_service' scripts/firewall.sh
grep -Fq 'SCANNER_LOG_SET_SIZE="${HVS_SCANNER_LOG_SET_SIZE:-$(saved_setting scanner_log_set_size 16384)}"' scripts/firewall.sh
grep -Fq 'read -r -t "$confirmation_timeout"' scripts/firewall.sh
grep -Fq 'safety_units_stopped()' scripts/firewall.sh
grep -Fq 'firewall_config_snapshot()' scripts/firewall.sh
grep -Fq 'ExecStartPre=-/usr/sbin/nft add table inet $TABLE_NAME' scripts/firewall.sh
! grep -Fq 'ExecStop=-/usr/sbin/nft delete table inet $TABLE_NAME' scripts/firewall.sh
grep -Fq 'Saved current firewall rules for rollback' scripts/firewall.sh
grep -Fq 'Safety timer armed' scripts/firewall.sh
if grep -Fq 'type filter hook forward priority filter; policy drop;' scripts/firewall.sh; then
  echo "Firewall must leave forwarding to WDTT and CSQTT" >&2
  exit 1
fi
if grep -Fq 'iptables -F' scripts/firewall.sh; then
  echo "Firewall must not flush iptables" >&2
  exit 1
fi

grep -Fq 'UDP_BUFFER_BYTES="${HVS_UDP_BUFFER_BYTES:-33554432}"' scripts/optimize.sh
grep -Fq 'net.core.rmem_max = $UDP_BUFFER_BYTES' scripts/optimize.sh
grep -Fq 'net.core.wmem_max = $UDP_BUFFER_BYTES' scripts/optimize.sh
grep -Fq 'net.core.netdev_max_backlog = $NETDEV_MAX_BACKLOG' scripts/optimize.sh
grep -Fq 'net.core.netdev_budget = $NETDEV_BUDGET' scripts/optimize.sh
grep -Fq 'net.core.optmem_max = $OPTMEM_MAX' scripts/optimize.sh
grep -Fq 'net.ipv4.udp_rmem_min = $UDP_MIN_BYTES' scripts/optimize.sh
grep -Fq 'net.ipv4.udp_wmem_min = $UDP_MIN_BYTES' scripts/optimize.sh
grep -Fq 'verify_profile()' scripts/optimize.sh
if grep -Fq 'tcp_congestion_control' scripts/optimize.sh; then
  echo "UDP optimizer must not tune kernel TCP congestion control" >&2
  exit 1
fi

grep -Fq '443/udp is publicly listening for Hysteria 2' scripts/diagnose.sh
grep -Fq '443/tcp is publicly listening for MTProto' scripts/diagnose.sh
grep -Fq '$WDTT_PORT/udp is publicly listening for WDTT' scripts/diagnose.sh
grep -Fq '$CSQTT_PEER_PORT/udp is publicly listening for CSQTT' scripts/diagnose.sh
grep -Fq '$CSQTT_WEB_PORT/tcp is publicly listening for the CSQTT web panel' scripts/diagnose.sh
grep -Fq 'container mtproto-proxy is running' scripts/diagnose.sh
grep -Fq 'container mtproto-mask-caddy is running' scripts/diagnose.sh
grep -Fq 'container wdtt is running' scripts/diagnose.sh
grep -Fq 'container csqtt is running' scripts/diagnose.sh
grep -Fq 'wdtt_port=$WDTT_PORT' vps-setup.sh
grep -Fq 'csqtt_peer_port=$CSQTT_PEER_PORT' vps-setup.sh
grep -Fq 'csqtt_web_port=$CSQTT_WEB_PORT' vps-setup.sh
grep -Fq 'scanner IPv4 blocklist is active' scripts/diagnose.sh
grep -Fq 'scanner activity logging is active' scripts/diagnose.sh
grep -Fq '$FIREWALL_SERVICE is enabled for boot' scripts/diagnose.sh
grep -Fq '"firewall_rules_saved":%s' scripts/diagnose.sh
grep -Fq '"firewall_safety_active":%s' scripts/diagnose.sh
grep -Fq 'XanMod kernel is active:' scripts/diagnose.sh

[[ "$(grep -Evc '^[[:space:]]*(#|$)' lists/cyberok-skipa-v4.txt)" -eq 151 ]]
[[ "$(grep -Ev '^[[:space:]]*(#|$)' lists/cyberok-skipa-v4.txt | git hash-object --stdin)" == "4ef46a9615e575f8192bb5a10adc9237709ae3d7" ]]
grep -Fq 'saved_setting blocklist_file "$SCRIPT_DIR/../lists/cyberok-skipa-v4.txt"' scripts/firewall.sh
grep -Fq 'collect_blocklist' scripts/firewall.sh
grep -Fq 'set scanner_blocklist_v4 {' scripts/firewall.sh
grep -Fq 'SCANNER_LOG_TAG="[scanners-activity]"' scripts/firewall.sh
grep -Fq 'limit name "scanner_log_all" add @scanner_port4' scripts/firewall.sh
grep -Fq 'limit name "scanner_log_all" add @scanner_proto4' scripts/firewall.sh
grep -Fq 'ip saddr @scanner_blocklist_v4 counter drop' scripts/firewall.sh
grep -Fq 'scanners-hits) scanners_hits ;;' scripts/firewall.sh

grep -Fq 'HYSTERIA_IMAGE="tobyxdd/hysteria:v2"' vps-setup.sh
grep -Fq "envsubst '\${HYSTERIA_PASSWORD}'" vps-setup.sh
grep -Fq "envsubst '\${HYSTERIA_IMAGE} \${HYSTERIA_CERT_DIR}'" vps-setup.sh
grep -Fq "envsubst '\${HYSTERIA_DOMAIN} \${HYSTERIA_PASSWORD}'" vps-setup.sh
grep -Fq 'share -c /etc/hysteria/client.yaml' vps-setup.sh
grep -Fq 'docker exec hysteria hysteria version' vps-setup.sh
grep -Fq 'docker exec hysteria hysteria version' scripts/diagnose.sh
grep -Fq 'Apply the nftables firewall? [y/N]:' vps-setup.sh
grep -Fq '[[ ${configure_firewall_input,,} == "y" ]] || return 0' vps-setup.sh
grep -Fq 'restart_ssh_listener()' vps-setup.sh
grep -Fq 'for unit in ssh.socket sshd.socket; do' vps-setup.sh
grep -Fq 'wait_for_ssh_listener "$SSH_PORT"' vps-setup.sh
grep -Fq 'XANMOD_BRANCH="${HVS_XANMOD_BRANCH:-lts}"' scripts/xanmod.sh
grep -Fq 'XANMOD_FP="D38D7D1DA1349567ADED882D86F7D09EE734E623"' scripts/xanmod.sh
grep -Fq 'Detected container virtualization' scripts/xanmod.sh
if grep -R -Fq 'docker exec hysteria version' vps-setup.sh scripts/diagnose.sh; then
  echo "Invalid Hysteria version command found" >&2
  exit 1
fi
if grep -Rqi 'xray' --exclude=smoke.sh --exclude-dir=.git .; then
  echo "Xray-specific content found" >&2
  exit 1
fi

SCANNER_MOCK_BIN="$TMP_DIR/scanner-mock-bin"
mkdir -p "$SCANNER_MOCK_BIN"
cat > "$SCANNER_MOCK_BIN/nft" <<'EOF'
#!/usr/bin/env bash
if [[ -n "${MOCK_NFT_CALLS:-}" ]]; then
  printf '%s\n' "$*" >> "$MOCK_NFT_CALLS"
fi
if [[ "${MOCK_NFT_MODE:-active}" == "active" ]]; then
  printf '%s\n' 'ip saddr @scanner_blocklist_v4 log prefix "[scanners-activity] "'
else
  printf '%s\n' 'ip saddr @scanner_blocklist_v4 counter drop'
fi
EOF
cat > "$SCANNER_MOCK_BIN/journalctl" <<'EOF'
#!/usr/bin/env bash
case "${MOCK_JOURNAL_MODE:-hits}" in
  hits)
    printf '%s\n' \
      '2026-08-13T04:17:22+0000 host kernel: [scanners-activity] IN=eth0 SRC=85.142.100.104 DST=203.0.113.10 LEN=60 PROTO=TCP SPT=43871 DPT=443 SYN' \
      '2026-08-13T04:17:23+00:00 host kernel: [scanners-activity] IN=eth0 SRC=85.142.100.104 DST=203.0.113.10 LEN=60 PROTO=TCP SPT=43871 DPT=443 SYN' \
      '2026-08-13T04:18:00+0000 host kernel: [scanners-activity] IN=eth0 SRC=212.192.158.168 DST=203.0.113.10 LEN=80 PROTO=UDP SPT=53000 DPT=443' \
      '2026-08-13T04:19:00+0000 host kernel: [scanners-activity] IN=eth0 SRC=85.142.100.104 DST=203.0.113.10 LEN=60 PROTO=TCP SPT=44000 DPT=80 SYN'
    ;;
  empty) exit 0 ;;
  fail) exit 2 ;;
  *) exit 3 ;;
esac
EOF
chmod +x "$SCANNER_MOCK_BIN/nft" "$SCANNER_MOCK_BIN/journalctl"

NFT_SNAPSHOT_CALLS="$TMP_DIR/nft-snapshot.calls"
PATH="$SCANNER_MOCK_BIN:$PATH" MOCK_NFT_CALLS="$NFT_SNAPSHOT_CALLS" bash -c '
  set -- status
  source scripts/firewall.sh >/dev/null
  firewall_config_snapshot >/dev/null
'
grep -Fxq -- '-s -t list table inet hysteria_vps_filter' "$NFT_SNAPSHOT_CALLS"
grep -Fxq -- '-s list set inet hysteria_vps_filter whitelist_v4' "$NFT_SNAPSHOT_CALLS"
grep -Fxq -- '-s list set inet hysteria_vps_filter whitelist_v6' "$NFT_SNAPSHOT_CALLS"
grep -Fxq -- '-s list set inet hysteria_vps_filter scanner_blocklist_v4' "$NFT_SNAPSHOT_CALLS"
grep -Fxq -- '-s list set inet hysteria_vps_filter manual_blocklist_v4' "$NFT_SNAPSHOT_CALLS"
grep -Fxq -- '-s list set inet hysteria_vps_filter manual_blocklist_v6' "$NFT_SNAPSHOT_CALLS"
! grep -Eq 'scanner_(port|proto)4' "$NFT_SNAPSHOT_CALLS"

run_scanner_hits() {
  local journal_mode="$1" nft_mode="${2:-active}"
  PATH="$SCANNER_MOCK_BIN:$PATH" MOCK_JOURNAL_MODE="$journal_mode" MOCK_NFT_MODE="$nft_mode" \
    bash -c 'set -euo pipefail; set -- status; source scripts/firewall.sh; require_root() { :; }; scanners_hits'
}

scanner_output="$(run_scanner_hits hits)"
[[ "${scanner_output%%$'\n'*}" == 'Logged scanner attempts (deduplicated, rate-limited):' ]]
! grep -Fq '[scanners-activity]' <<< "$scanner_output"
[[ "$(grep -c '^SOURCE: ' <<< "$scanner_output")" -eq 2 ]]
grep -Fxq 'SOURCE: 85.142.100.104' <<< "$scanner_output"
grep -Fxq 'SOURCE: 212.192.158.168' <<< "$scanner_output"
grep -Eq '^PROTO[[:space:]]+PORT[[:space:]]+ATTEMPT$' <<< "$scanner_output"
grep -Eq '^TCP[[:space:]]+443[[:space:]]+2026-08-13 04:17:23$' <<< "$scanner_output"
grep -Eq '^UDP[[:space:]]+443[[:space:]]+2026-08-13 04:18:00$' <<< "$scanner_output"
grep -Eq '^TCP[[:space:]]+80[[:space:]]+2026-08-13 04:19:00$' <<< "$scanner_output"

scanner_output="$(run_scanner_hits empty)"
grep -Fq 'No scanners-activity events logged since the current boot' <<< "$scanner_output"

if run_scanner_hits fail > "$TMP_DIR/scanners-hits-fail.log" 2>&1; then
  echo "scanners-hits unexpectedly accepted a journalctl failure" >&2
  exit 1
fi
grep -Fq 'Could not read the kernel journal' "$TMP_DIR/scanners-hits-fail.log"

if run_scanner_hits hits inactive > "$TMP_DIR/scanners-hits-inactive.log" 2>&1; then
  echo "scanners-hits unexpectedly accepted inactive logging" >&2
  exit 1
fi
grep -Fq 'Scanner activity logging is not active; run firewall.sh apply first' \
  "$TMP_DIR/scanners-hits-inactive.log"

(
  HVS_CONF_DIR="$TMP_DIR/conf"
  HVS_STATE_DIR="$TMP_DIR/state"
  SSH_PORT=2222
  unset SSH_CONNECTION SSH_CLIENT
  source scripts/firewall.sh
  configure_stack_ports
  validate_settings
  collect_whitelist
  collect_blocklist
  collect_manual_blocklist
  generate_ruleset "$TMP_DIR/firewall.nft"
  TCP_PORTS="80,443,8443"
  WHITELIST="203.0.113.10,2001:db8::10/128"
  SYN_RATE=17
  UDP_RATE=19
  UDP_PORTS=443,8443
  collect_whitelist
  generate_ruleset "$TMP_DIR/custom.nft" "$TABLE_NAME" 1
  NFT_FILE="$TMP_DIR/custom.nft"
  grep -Fq 'udp dport { 443, 8443 }' "$NFT_FILE"
  grep -Fq 'comment "hysteria-whitelist"' "$NFT_FILE"
  MANUAL4=(198.51.100.3)
  MANUAL6=(2001:db8::3)
  generate_manual_ruleset "$TMP_DIR/custom-block.nft"
  grep -Fq 'elements = { 198.51.100.3 }' "$TMP_DIR/custom-block.nft"
  grep -Fq 'elements = { 2001:db8::3 }' "$TMP_DIR/custom-block.nft"
  NFT_FILE="$TMP_DIR/custom-block.nft"
  MANUAL4=()
  MANUAL6=()
  generate_manual_ruleset "$TMP_DIR/custom-unblock.nft"
  cmp "$TMP_DIR/custom.nft" "$TMP_DIR/custom-unblock.nft"
  [[ "$(normalize_manual_ip 2001:db8::1)" == "$(normalize_manual_ip 2001:0DB8:0000:0000:0000:0000:0000:0001)" ]]
  [[ "$(normalize_manual_ip ::)" == "$(normalize_manual_ip 0:0:0:0:0:0:0:0)" ]]
  [[ "$(normalize_manual_ip 179.51.187.255/22)" == 179.51.184.0/22 ]]
  [[ "$(normalize_manual_ip 192.0.2.3/31)" == 192.0.2.2/31 ]]
  [[ "$(normalize_manual_ip 192.0.2.3/32)" == 192.0.2.3 ]]
  [[ "$(normalize_manual_ip 192.0.2.3/0)" == 0.0.0.0/0 ]]
  [[ "$(normalize_manual_ip 2001:db8:abcd:ffff:ffff::1/65)" == 2001:db8:abcd:ffff:8000:0:0:0/65 ]]
  [[ "$(normalize_manual_ip 2001:db8::3/127)" == 2001:db8:0:0:0:0:0:2/127 ]]
  [[ "$(normalize_manual_ip 2001:db8::1/128)" == "$(normalize_manual_ip 2001:db8::1)" ]]
  [[ "$(normalize_manual_ip 2001:db8::1/0)" == 0:0:0:0:0:0:0:0/0 ]]
  for invalid in 256.0.0.1 192.0.2.1/33 2001:db8::/129 192.0.2.1/ 192.0.2.1/-1 192.0.2.1/24/1; do
    if normalize_manual_ip "$invalid" >/dev/null 2>&1; then
      echo "Invalid manual IP/CIDR was accepted: $invalid" >&2
      exit 1
    fi
  done
  MANUAL_BLOCKLIST_FILE="$TMP_DIR/legacy-manual.txt"
  printf '%s\n' '2001:0DB8:0000:0000:0000:0000:0000:0001' > "$MANUAL_BLOCKLIST_FILE"
  collect_manual_blocklist
  [[ "${MANUAL6[0]}" == "$(normalize_manual_ip 2001:db8::1)" ]]
  NFT_FILE="$TMP_DIR/custom.nft"
  # A failed enable must restore all previous files, including the unit.
  mkdir -p "$STATE_DIR" "$CONF_DIR"
  SERVICE_FILE="$TMP_DIR/service"
  echo old > "$SERVICE_FILE"
  echo old > "$STATE_DIR/firewall.state"
  iptables() {
    if [[ "$3" == -S ]]; then echo '-P FORWARD ACCEPT'; else echo "$5" > "$TMP_DIR/policy"; fi
  }
  systemctl() { [[ "$1" != enable ]]; }
  if persist_firewall "$TMP_DIR/firewall.nft"; then exit 1; fi
  [[ "$(<"$TMP_DIR/policy")" == ACCEPT && ! -e "$STATE_DIR/firewall.forward" ]]
  cmp "$NFT_FILE" "$TMP_DIR/custom-unblock.nft"
  [[ "$(<"$SERVICE_FILE")" == old && "$(<"$STATE_DIR/firewall.state")" == old ]]
  systemctl() { :; }
  persist_firewall "$TMP_DIR/custom-unblock.nft"
  [[ "$(<"$TMP_DIR/policy")" == DROP && "$(<"$STATE_DIR/firewall.forward")" == ACCEPT ]]
  HVS_STATE_DIR="$STATE_DIR" bash -c '
    source scripts/firewall.sh
    [[ "$UDP_PORTS" == 443,8443 && "$UDP_RATE" == 19 && "$SYN_RATE" == 17 ]]
    [[ "$WHITELIST" == 203.0.113.10,* ]]
  '
  HVS_STATE_DIR="$STATE_DIR" HVS_WHITELIST='' bash -c '
    source scripts/firewall.sh
    [[ -z "$WHITELIST" ]]
  '
)

(
  unset HVS_XANMOD_BRANCH HVS_XANMOD_REPO_URL HVS_XANMOD_PACKAGE HVS_XANMOD_DKMS_TOOLS
  unset cpu_level fingerprint
  official=https://deb.xanmod.org
  tuna=https://mirrors.tuna.tsinghua.edu.cn/xanmod
  source_file="$TMP_DIR/xanmod-release.sources"

  # Exercise install without root, network access or changes to the host.
  run_xanmod() (
    source scripts/xanmod.sh --help >/dev/null
    SOURCE_FILE="$source_file"
    STATE_DIR="$TMP_DIR"
    STATE_FILE="$STATE_DIR/xanmod.state"
    require_root() { :; }
    preflight() { :; }
    codename() { echo bookworm; }
    cpu_psabi_level() { echo "${cpu_level:-3}"; }
    install() { :; }
    curl() { [[ "$*" == *https://gitlab.com/afrd.gpg* ]]; }
    gpg() {
      if [[ "$1" == --show-keys ]]; then
        printf 'fpr:::::::::%s:\n' "${fingerprint:-D38D7D1DA1349567ADED882D86F7D09EE734E623}"
      fi
    }
    apt-cache() { :; }
    apt-get() {
      echo "$*" >> "$TMP_DIR/apt.calls"
      if [[ "$1" == update && -f "$SOURCE_FILE" ]]; then
        grep '^URIs:' "$SOURCE_FILE" >> "$TMP_DIR/apt.uris"
      fi
    }
    install_xanmod
  )

  check_xanmod() {
    local expected="$1" package="$2"
    : > "$TMP_DIR/apt.uris"
    : > "$TMP_DIR/apt.calls"
    run_xanmod 2>&1 | tee "$TMP_DIR/xanmod.log"
    [[ "$(cat "$TMP_DIR/apt.uris")" == "URIs: $expected" ]]
    [[ "$(grep '^URIs:' "$source_file")" == "URIs: $expected" ]]
    grep -Fxq 'Signed-By: /etc/apt/keyrings/xanmod-archive-keyring.gpg' "$source_file"
    grep -Fxq "install -y $package" "$TMP_DIR/apt.calls"
    grep -Fq "$expected" "$TMP_DIR/xanmod.log"
  }

  cpu_level=1 check_xanmod "$official" linux-xanmod-lts-x64v1
  HVS_XANMOD_BRANCH=main HVS_XANMOD_REPO_URL="$tuna" check_xanmod "$tuna" linux-xanmod-x64v3
  check_xanmod "$official" linux-xanmod-lts-x64v3
  cpu_level=2 HVS_XANMOD_BRANCH=edge HVS_XANMOD_REPO_URL="$tuna/" check_xanmod "$tuna" linux-xanmod-edge-x64v2
  HVS_XANMOD_BRANCH=rt HVS_XANMOD_REPO_URL=https://mirror.example:8443/repo/// \
    check_xanmod https://mirror.example:8443/repo linux-xanmod-rt-x64v3
  HVS_XANMOD_REPO_URL="" check_xanmod "$official" linux-xanmod-lts-x64v3

  cp "$source_file" "$TMP_DIR/xanmod.before"
  check_xanmod "$official" linux-xanmod-lts-x64v3
  cmp "$TMP_DIR/xanmod.before" "$source_file"
  : > "$TMP_DIR/apt.calls"
  for invalid in http://example.org https:// https:///repo https://host:65536 https://user@host \
      " $tuna" "$tuna " "$tuna?query" "$tuna#fragment" \
      "$tuna"$'\tfoo' "$tuna"$'\nTrusted: yes' "$tuna"$'\r' "$tuna"$'\x1b'; do
    if HVS_XANMOD_REPO_URL="$invalid" run_xanmod > "$TMP_DIR/xanmod.log" 2>&1; then
      echo "Invalid XanMod URL was accepted" >&2
      exit 1
    fi
    grep -Fq 'HVS_XANMOD_REPO_URL' "$TMP_DIR/xanmod.log"
  done
  [[ ! -s "$TMP_DIR/apt.calls" ]]
  cmp "$TMP_DIR/xanmod.before" "$source_file"
  if fingerprint=wrong HVS_XANMOD_REPO_URL="$tuna" run_xanmod > "$TMP_DIR/xanmod.log" 2>&1; then
    echo "Invalid XanMod key was accepted" >&2
    exit 1
  fi
  grep -Fq 'Could not fetch a valid XanMod key' "$TMP_DIR/xanmod.log"
  cmp "$TMP_DIR/xanmod.before" "$source_file"
)

(
  HVS_STATE_DIR="$TMP_DIR/compat-state"
  mkdir -p "$HVS_STATE_DIR"
  printf '%s\n' 'tcp_ports=80,443,46002,12000' 'udp_ports=443,56000,46000,12001' > "$HVS_STATE_DIR/firewall.state"
  source scripts/firewall.sh
  HVS_WDTT_PORT=57000 HVS_CSQTT_PEER_PORT=47000 HVS_CSQTT_WEB_PORT=47002 configure_stack_ports
  [[ "$TCP_PORTS" == 80,443,47002,12000 && "$UDP_PORTS" == 443,57000,47000,12001 ]]
  [[ "$CSQTT25_PEER_PORT" == 46010 && "$CSQTT25_WEB_PORT" == 46012 ]]
  printf '%s\n' 'tcp_ports=80,443,12000' 'udp_ports=443,57000,12001' \
    'wdtt_port=57000' 'csqtt_web_port=47002' 'csqtt_peer_port=47000' > "$HVS_STATE_DIR/firewall.state"
  configure_stack_ports
  [[ "$WDTT_PORT" == 57000 && "$CSQTT_WEB_PORT" == 47002 && "$CSQTT_PEER_PORT" == 47000 ]]
  [[ "$TCP_PORTS" == 80,443,12000 && "$UDP_PORTS" == 443,57000,12001 ]]
  HVS_WDTT_PORT=58000 HVS_CSQTT_WEB_PORT=48002 configure_stack_ports
  [[ "$TCP_PORTS" == 80,443,12000 && "$UDP_PORTS" == 443,58000,12001 ]]
  [[ "$(remap_service_ports 443,57000,47000 57000 47000 47000 57000)" == 443,47000,57000 ]]
  rm "$HVS_STATE_DIR/firewall.state"
  printf '%s\n' 'wdtt_port=57000' 'csqtt_web_port=47002' 'csqtt_peer_port=47000' > "$HVS_STATE_DIR/install.env"
  configure_stack_ports
  [[ "$TCP_PORTS" == 80,443,47002 && "$UDP_PORTS" == 443,57000,47000 ]]
  rm "$HVS_STATE_DIR/install.env"
  for port in 443 56000 56001 46000 0 65536 0443; do
    if CSQTT25_PEER_PORT="$port" load_stack_ports; then exit 1; fi
  done
  for port in 80 443 46002 2222 46003 46004 8443 8081 8444; do
    if CSQTT25_WEB_PORT="$port" load_stack_ports 2222; then exit 1; fi
  done
  HVS_MTPROTO_DIR="$TMP_DIR"
  printf '%s\n' '[censorship]' 'mask_port = 9443' '[web]' 'enabled = true' 'port = 9081' 'mask_backend = "127.0.0.1:9444"' > "$TMP_DIR/config.toml"
  for port in 9443 9444 9081; do
    if load_stack_ports "$port"; then exit 1; fi
  done
  if (HVS_TCP_PORTS=80,443,46012 TCP_PORTS=80,443,46012 configure_stack_ports); then exit 1; fi
)
echo "SMOKE: OK"
