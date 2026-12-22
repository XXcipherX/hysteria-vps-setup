#!/usr/bin/env bash

set -euo pipefail

SSH_KEY_TEST_FILE=""
DOCKER_INSTALLER_FILE=""
RENDER_TMP_FILE=""
CLIENT_URI=""

cleanup() {
  if [[ -n "$SSH_KEY_TEST_FILE" ]]; then
    rm -f -- "$SSH_KEY_TEST_FILE"
  fi
  if [[ -n "$DOCKER_INSTALLER_FILE" ]]; then
    rm -f -- "$DOCKER_INSTALLER_FILE"
  fi
  if [[ -n "$RENDER_TMP_FILE" ]]; then
    rm -f -- "$RENDER_TMP_FILE"
  fi
}

trap cleanup EXIT
trap 'echo "Error on line $LINENO. Exit code: $?" >&2' ERR

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/hysteria-vps-setup"
STATE_DIR="/var/lib/hysteria-vps-setup"
CLIENT_CONFIG="$STATE_DIR/client.yaml"
BACKUP_ROOT="/var/backups/hysteria-vps-setup"
BACKUP_DIR="$BACKUP_ROOT/$(date +%Y%m%d-%H%M%S)"
HYSTERIA_IMAGE="tobyxdd/hysteria:v2"
MTPROTO_DIR="${HVS_MTPROTO_DIR:-/opt/mtproto-proxy}"
# shellcheck source=scripts/stack-ports.sh
source "$SCRIPT_DIR/scripts/stack-ports.sh"
HYSTERIA_CERT_DIR=""
SSH_SAFETY_UNIT="hysteria-vps-ssh-safety"
SSH_SAFETY_DELAY="${HVS_SAFETY_DELAY:-300}"
export DEBIAN_FRONTEND=noninteractive

info() { printf '[*] %s\n' "$*"; }
ok() { printf '[+] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die() { printf '[x] %s\n' "$*" >&2; exit 1; }

backup_path() {
  local path="$1"
  if [[ -e "$path" || -L "$path" ]]; then
    mkdir -p "$(dirname -- "$BACKUP_DIR$path")"
    cp -a -- "$path" "$BACKUP_DIR$path"
    info "Backed up $path to $BACKUP_DIR$path"
  fi
}

require_root() {
  if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    die "Please run as root"
  fi
}

check_platform() {
  command -v apt-get >/dev/null 2>&1 || die "This installer requires an apt-based Debian/Ubuntu system"
  command -v systemctl >/dev/null 2>&1 || die "This installer requires systemd"
  [[ -d /run/systemd/system ]] || die "systemd is not running"
}

check_repository_files() {
  local file
  for file in client compose hysteria; do
    [[ -f "$SCRIPT_DIR/templates_for_script/$file" ]] || die "Missing required template: $file"
  done
  for file in firewall.sh optimize.sh; do
    [[ -f "$SCRIPT_DIR/scripts/$file" ]] || die "Missing required script: $file"
  done
  [[ -f "$SCRIPT_DIR/lists/cyberok-skipa-v4.txt" ]] \
    || die "Missing required scanner blocklist: lists/cyberok-skipa-v4.txt"
}

confirm_reinstall() {
  local answer
  [[ -e "$INSTALL_DIR" || -e "$STATE_DIR/install.env" ]] || return 0
  warn "An existing hysteria-vps-setup installation was found."
  read -r -e -p "Back it up and replace its generated configuration? [y/N]: " answer
  [[ "$answer" =~ ^[Yy]$ ]] || die "Installation cancelled"
}

install_dependencies() {
  info "Installing base dependencies..."
  apt-get update
  apt-get install -y \
    ca-certificates curl dnsutils gettext-base idn iproute2 nftables \
    openssh-client openssh-server openssl sudo
}

read_domain() {
  local input_domain converted_domain dns_records answer

  read -r -e -p "Enter the existing MTProto TLS domain: " input_domain
  while [[ -z "$input_domain" ]]; do
    read -r -e -p "Domain cannot be empty. Enter the MTProto TLS domain: " input_domain
  done
  input_domain="${input_domain%.}"

  if ! converted_domain="$(printf '%s\n' "$input_domain" | idn)"; then
    die "Could not convert the domain to IDNA"
  fi
  if ! [[ "$converted_domain" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]]; then
    die "Invalid domain: $converted_domain"
  fi
  HYSTERIA_DOMAIN="${converted_domain,,}"
  export HYSTERIA_DOMAIN

  dns_records="$(
    dig +short A "$HYSTERIA_DOMAIN"
    dig +short AAAA "$HYSTERIA_DOMAIN"
  )"
  if [[ -z "$dns_records" ]]; then
    read -r -e -p "The domain has no A or AAAA record. Continue anyway? [y/N]: " answer
    [[ "$answer" =~ ^[Yy]$ ]] || die "Come back after DNS is configured"
  else
    info "DNS records found:"
    printf '%s\n' "$dns_records"
  fi
}

prepare_shared_certificate() {
  HYSTERIA_CERT_DIR="${HVS_MTPROTO_CERT_DIR:-$MTPROTO_DIR/caddy/ssl/mtproto-mask/$HYSTERIA_DOMAIN}"
  [[ "$HYSTERIA_CERT_DIR" == /* ]] || die "MTProto certificate directory must be absolute"
  [[ -r "$HYSTERIA_CERT_DIR/cert.pem" ]] \
    || die "MTProto certificate is missing: $HYSTERIA_CERT_DIR/cert.pem"
  [[ -r "$HYSTERIA_CERT_DIR/key.pem" ]] \
    || die "MTProto private key is missing: $HYSTERIA_CERT_DIR/key.pem"
  local cert_key private_key
  openssl x509 -in "$HYSTERIA_CERT_DIR/cert.pem" -noout -checkhost "$HYSTERIA_DOMAIN" \
    | grep -F 'does match certificate' >/dev/null \
    || die "MTProto certificate does not cover $HYSTERIA_DOMAIN"
  cert_key="$(openssl x509 -in "$HYSTERIA_CERT_DIR/cert.pem" -noout -pubkey)"
  private_key="$(openssl pkey -in "$HYSTERIA_CERT_DIR/key.pem" -pubout)"
  [[ -n "$cert_key" && "$cert_key" == "$private_key" ]] || die "MTProto key does not match the certificate"
  export HYSTERIA_CERT_DIR
}

read_security_options() {
  read -r -e -p "Configure SSH security? Do this on first run only. [y/N]: " configure_ssh_input
  if [[ ${configure_ssh_input,,} != "y" ]]; then
    SSH_PORT=""
    SSH_USER=""
    export SSH_PORT SSH_USER
  else
    read -r -e -p "Enter SSH port (default 22; TCP ports 80, 443, $CSQTT_WEB_PORT and $CSQTT25_WEB_PORT are reserved): " input_ssh_port
    input_ssh_port="${input_ssh_port:-22}"
    while ! distinct_ports TCP 80 443 "$CSQTT_WEB_PORT" "$CSQTT25_WEB_PORT" "$input_ssh_port" \
      || { ssh_port_is_listening "$input_ssh_port" && ! sshd -T | grep -Fx "port $input_ssh_port" >/dev/null; }; do
      read -r -e -p "Invalid or reserved port. Enter again: " input_ssh_port
      input_ssh_port="${input_ssh_port:-22}"
    done
    SSH_PORT="$input_ssh_port"
    export SSH_PORT

    read -r -e -p "Enter SSH public key: " input_ssh_pbk
    SSH_KEY_TEST_FILE="$(mktemp)"
    printf '%s\n' "$input_ssh_pbk" > "$SSH_KEY_TEST_FILE"
    while ! ssh-keygen -l -f "$SSH_KEY_TEST_FILE" >/dev/null 2>&1; do
      warn "The public key is invalid. Paste a complete OpenSSH public key."
      read -r -e -p "Enter SSH public key: " input_ssh_pbk
      printf '%s\n' "$input_ssh_pbk" > "$SSH_KEY_TEST_FILE"
    done
    rm -f -- "$SSH_KEY_TEST_FILE"
    SSH_KEY_TEST_FILE=""
  fi

  read -r -e -p "Apply the nftables firewall? [y/N]: " configure_firewall_input
}

read_performance_options() {
  read -r -e -p "Apply the recommended Hysteria UDP buffer profile? [y/N]: " configure_optimize_input
}

docker_install() {
  DOCKER_INSTALLER_FILE="$(mktemp)"
  curl -fsSL https://get.docker.com -o "$DOCKER_INSTALLER_FILE"
  bash "$DOCKER_INSTALLER_FILE"
  rm -f -- "$DOCKER_INSTALLER_FILE"
  DOCKER_INSTALLER_FILE=""
}

ensure_docker() {
  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    info "Installing Docker Engine and Compose..."
    docker_install
  fi
  unset COMPOSE_REMOVE_ORPHANS
  systemctl enable --now docker
}

check_hysteria_owner() {
  local project pid=0 sockets
  if project="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' hysteria 2>/dev/null)"; then
    [[ "$project" == hysteria-vps-setup ]] || die "Container hysteria belongs to a different project"
    pid="$(docker inspect -f '{{.State.Pid}}' hysteria)"
  fi
  sockets="$(ss -H -lunp 'sport = :443')"
  if [[ -n "$sockets" ]] && { [[ "$pid" == 0 ]] || grep -Fv "pid=$pid," <<< "$sockets" >/dev/null; }; then
    die "UDP 443 is already used by another service"
  fi
}

generate_credentials() {
  local candidate

  HYSTERIA_PASSWORD="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
  [[ -n "$HYSTERIA_PASSWORD" ]] || die "Failed to generate the Hysteria password"
  export HYSTERIA_PASSWORD HYSTERIA_IMAGE

  if [[ ${configure_ssh_input,,} == "y" ]]; then
    while true; do
      candidate="u$(openssl rand -hex 4)"
      if ! getent passwd "$candidate" >/dev/null 2>&1; then
        SSH_USER="$candidate"
        break
      fi
    done
    export SSH_USER
  fi
}

render_configs() {
  backup_path "$INSTALL_DIR/docker-compose.yml"
  backup_path "$INSTALL_DIR/hysteria/config.yaml"
  backup_path "$CLIENT_CONFIG"

  install -d -m 0755 "$INSTALL_DIR" "$INSTALL_DIR/hysteria"
  install -d -m 0700 "$STATE_DIR"

  RENDER_TMP_FILE="$(mktemp "$INSTALL_DIR/.compose.XXXXXX")"
  # shellcheck disable=SC2016 # envsubst needs literal variable names.
  envsubst '${HYSTERIA_IMAGE} ${HYSTERIA_CERT_DIR}' \
    < "$SCRIPT_DIR/templates_for_script/compose" > "$RENDER_TMP_FILE"
  install -m 0644 "$RENDER_TMP_FILE" "$INSTALL_DIR/docker-compose.yml"
  rm -f -- "$RENDER_TMP_FILE"

  RENDER_TMP_FILE="$(mktemp "$INSTALL_DIR/.hysteria.XXXXXX")"
  # shellcheck disable=SC2016 # envsubst needs literal variable names.
  envsubst '${HYSTERIA_PASSWORD}' < "$SCRIPT_DIR/templates_for_script/hysteria" > "$RENDER_TMP_FILE"
  install -m 0600 "$RENDER_TMP_FILE" "$INSTALL_DIR/hysteria/config.yaml"
  rm -f -- "$RENDER_TMP_FILE"

  RENDER_TMP_FILE="$(mktemp "$STATE_DIR/.client.XXXXXX")"
  # shellcheck disable=SC2016 # envsubst needs literal variable names.
  envsubst '${HYSTERIA_DOMAIN} ${HYSTERIA_PASSWORD}' \
    < "$SCRIPT_DIR/templates_for_script/client" > "$RENDER_TMP_FILE"
  install -m 0600 "$RENDER_TMP_FILE" "$CLIENT_CONFIG"
  rm -f -- "$RENDER_TMP_FILE"

  RENDER_TMP_FILE=""
}

add_user() {
  local sudoers_file="/etc/sudoers.d/$SSH_USER"

  useradd -m "$SSH_USER" -s /bin/bash
  install -d -m 0700 -o "$SSH_USER" -g "$SSH_USER" "/home/$SSH_USER/.ssh"
  printf '%s\n' "$input_ssh_pbk" > "/home/$SSH_USER/.ssh/authorized_keys"
  chmod 0600 "/home/$SSH_USER/.ssh/authorized_keys"

  printf '%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$SSH_USER" > "$sudoers_file"
  chmod 0440 "$sudoers_file"
  visudo -cf "$sudoers_file" >/dev/null

  printf 'sudo -i\n' > "/home/$SSH_USER/.bash_profile"
  chown -R "$SSH_USER:$SSH_USER" "/home/$SSH_USER"
  usermod -aG docker "$SSH_USER"
  passwd -l "$SSH_USER" >/dev/null 2>&1
}

ssh_port_is_listening() {
  local port="$1"
  ss -H -ltn "sport = :$port" 2>/dev/null | grep -q .
}

restart_ssh_listener() {
  local unit socket_unit=""

  for unit in ssh.socket sshd.socket; do
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
      socket_unit="$unit"
      break
    fi
  done

  if [[ -n "$socket_unit" ]]; then
    systemctl daemon-reload
    systemctl restart "$socket_unit"
  else
    systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service
  fi
}

wait_for_ssh_listener() {
  local port="$1" attempt

  for attempt in {1..10}; do
    if ssh_port_is_listening "$port"; then
      return 0
    fi
    sleep 1
  done

  warn "SSH is not listening on configured port $port"
  return 1
}

arm_ssh_safety() {
  local conf="/etc/ssh/sshd_config"
  local dropin_dir="/etc/ssh/sshd_config.d"
  local backup_conf="$BACKUP_DIR$conf"
  local backup_dropin="$BACKUP_DIR$dropin_dir/00-hysteria-vps-hardened.conf"

  systemctl stop "$SSH_SAFETY_UNIT.timer" "$SSH_SAFETY_UNIT.service" >/dev/null 2>&1 || true
  # shellcheck disable=SC2016 # Positional parameters expand inside the child shell.
  systemd-run --quiet --unit="$SSH_SAFETY_UNIT" --on-active="${SSH_SAFETY_DELAY}s" \
    /bin/bash -c '
      cp -a -- "$1" "$2"
      if [[ -f "$4" ]]; then
        cp -a -- "$4" "$3/00-hysteria-vps-hardened.conf"
      else
        rm -f -- "$3/00-hysteria-vps-hardened.conf"
      fi
      if sshd -t; then
        socket_unit=""
        for unit in ssh.socket sshd.socket; do
          if systemctl is-active --quiet "$unit" 2>/dev/null; then
            socket_unit="$unit"
            break
          fi
        done
        if [[ -n "$socket_unit" ]]; then
          systemctl daemon-reload
          systemctl restart "$socket_unit"
        else
          systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service
        fi
      fi
    ' _ "$backup_conf" "$conf" "$dropin_dir" "$backup_dropin"
  info "SSH safety timer armed for ${SSH_SAFETY_DELAY}s"
}

disarm_ssh_safety() {
  systemctl stop "$SSH_SAFETY_UNIT.timer" "$SSH_SAFETY_UNIT.service" >/dev/null 2>&1 || true
}

restore_ssh_config() {
  local conf="/etc/ssh/sshd_config"
  local dropin_dir="/etc/ssh/sshd_config.d"
  local backup_conf="$BACKUP_DIR$conf"
  local backup_dropin="$BACKUP_DIR$dropin_dir/00-hysteria-vps-hardened.conf"

  cp -a -- "$backup_conf" "$conf"
  if [[ -f "$backup_dropin" ]]; then
    cp -a -- "$backup_dropin" "$dropin_dir/"
  else
    rm -f -- "$dropin_dir/00-hysteria-vps-hardened.conf"
  fi
  sshd -t || die "The backed-up SSH configuration is invalid"
  restart_ssh_listener
  warn "Previous SSH configuration restored"
}

sshd_edit() {
  local conf="/etc/ssh/sshd_config"

  backup_path "$conf"
  backup_path /etc/ssh/sshd_config.d
  arm_ssh_safety
  install -d -m 0755 /etc/ssh/sshd_config.d

  sed -i 's|^[[:space:]]*Include[[:space:]]\+/etc/ssh/sshd_config.d/\*.conf|#&|' "$conf"
  sed -i '1iInclude /etc/ssh/sshd_config.d/*.conf' "$conf"

  cat > /etc/ssh/sshd_config.d/00-hysteria-vps-hardened.conf <<EOF
Port $SSH_PORT
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PubkeyAuthentication yes
EOF

  if ! sshd -t || [[ "$(sshd -T | awk '$1 == "port" {print $2}' | sort -u)" != "$SSH_PORT" ]]; then
    restore_ssh_config
    disarm_ssh_safety
    die "sshd configuration validation failed; previous configuration restored"
  fi
  if ! restart_ssh_listener || ! wait_for_ssh_listener "$SSH_PORT"; then
    restore_ssh_config
    disarm_ssh_safety
    die "SSH listener validation failed"
  fi
}

configure_ssh() {
  local answer

  [[ ${configure_ssh_input,,} == "y" ]] || return 0
  add_user
  sshd_edit
  ok "SSH hardened. New key-only user: $SSH_USER; port: $SSH_PORT"

  echo "Open a new SSH session now and verify key-only access before confirming."
  read -r -p "Is the new SSH access working? [y/N]: " answer
  if [[ "$answer" =~ ^[Yy]$ ]]; then
    disarm_ssh_safety
    ok "SSH changes confirmed; safety timer disarmed"
  else
    restore_ssh_config
    disarm_ssh_safety
    die "SSH changes were not confirmed; previous configuration restored"
  fi
}

configure_firewall() {
  [[ ${configure_firewall_input,,} == "y" ]] || return 0

  if [[ -z "$SSH_PORT" ]]; then
    SSH_PORT="$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }' | sort -un)"
    if ! [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || ! ssh_port_is_listening "$SSH_PORT"; then
      die "Could not uniquely detect the listening SSH port; firewall was not changed"
    fi
    export SSH_PORT
    info "Detected listening SSH port: $SSH_PORT"
  fi

  SSH_PORT="$SSH_PORT" HVS_WDTT_PORT="$WDTT_PORT" HVS_CSQTT_PEER_PORT="$CSQTT_PEER_PORT" \
    HVS_CSQTT_WEB_PORT="$CSQTT_WEB_PORT" bash "$SCRIPT_DIR/scripts/firewall.sh" apply
  ok "Firewall setup completed"
}

apply_performance_profile() {
  [[ ${configure_optimize_input,,} == "y" ]] || return 0
  bash "$SCRIPT_DIR/scripts/optimize.sh" apply
}

container_running() {
  [[ "$(docker inspect --format '{{.State.Running}}' "$1" 2>/dev/null || true)" == "true" ]]
}

hysteria_version() {
  docker exec hysteria hysteria version 2>/dev/null |
    awk '/^Version:/ { sub(/^Version:[[:space:]]*/, ""); print; exit }' || true
}

start_services() {
  local attempt

  info "Validating Compose configuration..."
  docker compose -p hysteria-vps-setup -f "$INSTALL_DIR/docker-compose.yml" config -q
  docker compose -p hysteria-vps-setup -f "$INSTALL_DIR/docker-compose.yml" pull

  info "Starting Hysteria 2..."
  docker compose -p hysteria-vps-setup -f "$INSTALL_DIR/docker-compose.yml" up -d

  for ((attempt = 1; attempt <= 20; attempt++)); do
    if container_running hysteria; then
      ok "Hysteria container is running"
      return 0
    fi
    sleep 2
  done

  docker compose -p hysteria-vps-setup -f "$INSTALL_DIR/docker-compose.yml" ps >&2 || true
  docker compose -p hysteria-vps-setup -f "$INSTALL_DIR/docker-compose.yml" logs --tail=100 >&2 || true
  die "Containers did not become healthy enough to remain running"
}

generate_client_uri() {
  info "Generating client URI with Hysteria..."
  if ! CLIENT_URI="$(
    docker run --rm \
      --add-host "$HYSTERIA_DOMAIN:127.0.0.1" \
      -v "$CLIENT_CONFIG:/etc/hysteria/client.yaml:ro" \
      "$HYSTERIA_IMAGE" share -c /etc/hysteria/client.yaml
  )"; then
    die "Hysteria could not generate the client URI"
  fi
  if [[ "$CLIENT_URI" != hysteria2://* || "$CLIENT_URI" == *[[:space:]]* ]]; then
    die "Hysteria returned an invalid client URI"
  fi
}

write_install_state() {
  local install_state_ssh_user=""

  if [[ ${configure_ssh_input,,} == "y" ]]; then
    install_state_ssh_user="$SSH_USER"
  fi

  install -d -m 0700 "$STATE_DIR"
  backup_path "$STATE_DIR/install.env"
  backup_path "$STATE_DIR/client.uri"

  cat > "$STATE_DIR/install.env" <<EOF
installed_at=$(date -Is)
install_dir=$INSTALL_DIR
domain=$HYSTERIA_DOMAIN
wdtt_port=$WDTT_PORT
csqtt_peer_port=$CSQTT_PEER_PORT
csqtt_web_port=$CSQTT_WEB_PORT
hysteria_image=$HYSTERIA_IMAGE
ssh_user=$install_state_ssh_user
ssh_port=$SSH_PORT
security_configured=${configure_ssh_input,,}
firewall_enabled=${configure_firewall_input,,}
optimize_enabled=${configure_optimize_input,,}
backup_dir=$BACKUP_DIR
EOF
  printf '%s\n' "$CLIENT_URI" > "$STATE_DIR/client.uri"
  chmod 0600 "$STATE_DIR/install.env" "$STATE_DIR/client.uri"
}

print_result() {
  local version
  version="$(hysteria_version)"

  echo
  ok "Hysteria 2 installation completed"
  [[ -n "$version" ]] && printf 'Version: %s\n' "$version"
  if [[ ${configure_ssh_input,,} == "y" ]]; then
    printf 'SSH user: %s\nSSH port: %s\n' "$SSH_USER" "$SSH_PORT"
  fi
  echo
  printf '%s\n' "$CLIENT_URI"
  echo
  printf 'Client YAML: %s (mode 0600)\n' "$CLIENT_CONFIG"
  printf 'Client URI: %s/client.uri (mode 0600)\n' "$STATE_DIR"
}

main() {
  require_root
  check_platform
  check_repository_files
  confirm_reinstall
  load_stack_ports
  install_dependencies
  read_domain
  prepare_shared_certificate
  read_security_options
  read_performance_options
  ensure_docker
  check_hysteria_owner
  generate_credentials
  render_configs
  configure_ssh
  configure_firewall
  apply_performance_profile
  start_services
  generate_client_uri
  write_install_state
  print_result
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
