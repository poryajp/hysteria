#!/usr/bin/env bash
set -euo pipefail

case "${TPROXY_ENABLE:-false}" in
  true|TRUE|1|yes|YES)
    ;;
  *)
    exec hysteria "$@"
    ;;
esac

TPROXY_TCP_PORT="${TPROXY_TCP_PORT:-12345}"
TPROXY_UDP_PORT="${TPROXY_UDP_PORT:-12345}"
TPROXY_MARK="${TPROXY_MARK:-1}"
TPROXY_TABLE="${TPROXY_TABLE:-100}"
TPROXY_BYPASS_IPS="${TPROXY_BYPASS_IPS:-}"

log() {
  echo "[entrypoint] $*"
}

warn() {
  echo "[entrypoint] WARNING: $*" >&2
}

# Locate config file from CLI arguments (-c / --config) or fallback paths
CONFIG_FILE=""
args=("$@")
i=0
while (( i < ${#args[@]} )); do
  arg="${args[$i]}"
  case "$arg" in
    -c|--config)
      if (( i + 1 < ${#args[@]} )); then
        CONFIG_FILE="${args[$((i + 1))]}"
      fi
      break
      ;;
    -c=*|--config=*)
      CONFIG_FILE="${arg#*=}"
      break
      ;;
  esac
  (( i += 1 ))
done

if [[ -z "${CONFIG_FILE}" ]]; then
  if [[ -f /etc/hysteria/config.yaml ]]; then
    CONFIG_FILE="/etc/hysteria/config.yaml"
  elif [[ -f /etc/hysteria/config.yml ]]; then
    CONFIG_FILE="/etc/hysteria/config.yml"
  fi
fi

declare -a BYPASS_LIST=()

add_bypass_ip() {
  local item="${1:-}"
  item="${item// /}"
  [[ -z "$item" ]] && return 0
  local existing
  if (( ${#BYPASS_LIST[@]} > 0 )); then
    for existing in "${BYPASS_LIST[@]}"; do
      [[ "$existing" == "$item" ]] && return 0
    done
  fi
  BYPASS_LIST+=("$item")
}

extract_server_host() {
  local cfg="$1"
  local raw=""
  raw="$(awk '
    /^[[:space:]]*server[[:space:]]*:/ {
      sub(/^[^:]*:[[:space:]]*/, "", $0)
      sub(/[[:space:]]+#.*$/, "", $0)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
      gsub(/^["'\'']|["'\'']$/, "", $0)
      print $0
      exit
    }
  ' "$cfg")"

  [[ -z "$raw" ]] && return 0

  # Strip hysteria2:// or hy2:// URI scheme and credentials/path
  raw="${raw#hysteria2://}"
  raw="${raw#hy2://}"
  if [[ "$raw" == *"@"* ]]; then
    raw="${raw#*@}"
  fi
  raw="${raw%%/*}"
  raw="${raw%%\?*}"

  # Bracketed IPv6 [addr]:port -> skip IPv4 extraction
  if [[ "$raw" == \[*\]* ]]; then
    return 0
  fi

  # Strip :port or :port-range
  if [[ "$raw" == *:* ]]; then
    raw="${raw%%:*}"
  fi

  echo "$raw"
}

if [[ -n "${CONFIG_FILE}" && -f "${CONFIG_FILE}" ]]; then
  if ! grep -Eq '^[[:space:]]*tcpTProxy[[:space:]]*:' "${CONFIG_FILE}"; then
    warn "tcpTProxy is not configured in ${CONFIG_FILE}; TCP transparent proxy will not accept traffic."
  fi
  if ! grep -Eq '^[[:space:]]*udpTProxy[[:space:]]*:' "${CONFIG_FILE}"; then
    warn "udpTProxy is not configured in ${CONFIG_FILE}; UDP transparent proxy will not accept traffic."
  fi

  SERVER_HOST="$(extract_server_host "${CONFIG_FILE}")"
  if [[ -n "${SERVER_HOST}" ]]; then
    if [[ "${SERVER_HOST}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
      add_bypass_ip "${SERVER_HOST}"
    else
      while IFS= read -r resolved_ip; do
        [[ -n "${resolved_ip}" ]] && add_bypass_ip "${resolved_ip}"
      done < <(getent ahostsv4 "${SERVER_HOST}" 2>/dev/null | awk '{print $1}' | sort -u || true)
    fi
  fi
else
  warn "Config file not found (${CONFIG_FILE:-unspecified}); skipping server IP auto-detection."
fi

if [[ -n "${TPROXY_BYPASS_IPS}" ]]; then
  IFS=', ' read -r -a extra_ips <<< "${TPROXY_BYPASS_IPS}"
  for ip in "${extra_ips[@]}"; do
    add_bypass_ip "$ip"
  done
fi

# Best-effort sysctl setup (may already be set via Docker sysctls)
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true

# Policy routing for TPROXY packets
ip rule del fwmark "${TPROXY_MARK}" lookup "${TPROXY_TABLE}" 2>/dev/null || true
ip rule add fwmark "${TPROXY_MARK}" lookup "${TPROXY_TABLE}"
ip route replace local 0.0.0.0/0 dev lo table "${TPROXY_TABLE}"

apply_nft_tproxy() {
  nft delete table ip hysteria_tproxy 2>/dev/null || true
  {
    cat <<EOF
table ip hysteria_tproxy {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    iifname "lo" return
    fib daddr type local return
    ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 } return
EOF
    if (( ${#BYPASS_LIST[@]} > 0 )); then
      local ip
      for ip in "${BYPASS_LIST[@]}"; do
        echo "    ip daddr ${ip} return"
      done
    fi
    cat <<EOF
    meta l4proto tcp tproxy to 127.0.0.1:${TPROXY_TCP_PORT} meta mark set ${TPROXY_MARK} accept
    meta l4proto udp tproxy to 127.0.0.1:${TPROXY_UDP_PORT} meta mark set ${TPROXY_MARK} accept
  }
}
EOF
  } | nft -f -
}

apply_iptables_tproxy() {
  iptables -t mangle -D PREROUTING -j HYSTERIA_TPROXY 2>/dev/null || true
  iptables -t mangle -F HYSTERIA_TPROXY 2>/dev/null || true
  iptables -t mangle -X HYSTERIA_TPROXY 2>/dev/null || true

  iptables -t mangle -N HYSTERIA_TPROXY
  iptables -t mangle -A HYSTERIA_TPROXY -i lo -j RETURN
  iptables -t mangle -A HYSTERIA_TPROXY -m addrtype --dst-type LOCAL -j RETURN

  local cidr
  for cidr in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
    iptables -t mangle -A HYSTERIA_TPROXY -d "${cidr}" -j RETURN
  done

  if (( ${#BYPASS_LIST[@]} > 0 )); then
    local ip
    for ip in "${BYPASS_LIST[@]}"; do
      iptables -t mangle -A HYSTERIA_TPROXY -d "${ip}" -j RETURN
    done
  fi

  iptables -t mangle -A HYSTERIA_TPROXY -p tcp -j TPROXY --on-ip 127.0.0.1 --on-port "${TPROXY_TCP_PORT}" --tproxy-mark "${TPROXY_MARK}"
  iptables -t mangle -A HYSTERIA_TPROXY -p udp -j TPROXY --on-ip 127.0.0.1 --on-port "${TPROXY_UDP_PORT}" --tproxy-mark "${TPROXY_MARK}"
  iptables -t mangle -A PREROUTING -j HYSTERIA_TPROXY
}

if command -v nft >/dev/null 2>&1 && apply_nft_tproxy; then
  log "TPROXY configured via nftables (tcp=${TPROXY_TCP_PORT}, udp=${TPROXY_UDP_PORT}, mark=${TPROXY_MARK}, table=${TPROXY_TABLE}, bypass=${BYPASS_LIST[*]:-none})"
else
  nft delete table ip hysteria_tproxy 2>/dev/null || true
  log "nftables TPROXY unavailable or failed; falling back to iptables..."
  apply_iptables_tproxy
  log "TPROXY configured via iptables (tcp=${TPROXY_TCP_PORT}, udp=${TPROXY_UDP_PORT}, mark=${TPROXY_MARK}, table=${TPROXY_TABLE}, bypass=${BYPASS_LIST[*]:-none})"
fi

exec hysteria "$@"
