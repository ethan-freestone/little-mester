#!/bin/sh
# CI-only, non-gating observations for a restricted disposable-guest reboot.
set -eu

unit_state() {
  state="$(systemctl is-active "$1" 2>/dev/null || true)"
  case "$state" in
    active|inactive|failed|activating|deactivating) printf '%s' "$state" ;;
    *) printf 'unknown' ;;
  esac
}

ipv4_address_state() {
  command -v ip >/dev/null 2>&1 || { printf 'unavailable'; return; }
  if ip -4 -o address show scope global 2>/dev/null \
      | grep -Eq ' inet [0-9.]+/[0-9]+'; then
    printf 'present'
  else
    printf 'missing'
  fi
}

ipv4_default_route_state() {
  command -v ip >/dev/null 2>&1 || { printf 'unavailable'; return; }
  if ip -4 route show default 2>/dev/null \
      | grep -Eq '^default via [0-9.]+ '; then
    printf 'present'
  else
    printf 'missing'
  fi
}

ssh_listener_state() {
  command -v ss >/dev/null 2>&1 || { printf 'unavailable'; return; }
  if ss -H -lnt4 'sport = :22' 2>/dev/null \
      | awk '$4 == "0.0.0.0:22" || ($4 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:22$/ && $4 !~ /^127\./) { found=1 } END { exit !found }'; then
    printf 'present'
  else
    printf 'missing'
  fi
}

nologin_file_state() {
  if [ -e /run/nologin ] || [ -L /run/nologin ]; then
    printf 'present'
  else
    printf 'absent'
  fi
}

sample() {
  label=$1
  printf 'KVM_GUEST_REBOOT_SAMPLE sample=%s ipv4_address=%s ipv4_default_route=%s networkd=%s networkd_wait_online=%s cloud_init_network=%s user_sessions=%s nologin_file=%s ssh_service=%s ssh_socket=%s ssh_listener=%s\n' \
    "$label" "$(ipv4_address_state)" "$(ipv4_default_route_state)" \
    "$(unit_state systemd-networkd.service)" \
    "$(unit_state systemd-networkd-wait-online.service)" \
    "$(unit_state cloud-init-network.service)" \
    "$(unit_state systemd-user-sessions.service)" \
    "$(nologin_file_state)" \
    "$(unit_state ssh.service)" "$(unit_state ssh.socket)" \
    "$(ssh_listener_state)"
}

sample early
sleep 12
sample middle
sleep 20
sample late
