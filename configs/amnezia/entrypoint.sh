#!/bin/bash
set -euo pipefail
log() { echo "{\"time\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"level\":\"$1\",\"component\":\"vpn-amnezia\",\"msg\":\"$2\"}"; }

# Config source: the file from the volume (written via web-ui → vpn-manager) wins;
# otherwise fall back to env WG_CONFIG (base64, legacy). Until a config is uploaded
# through the UI, the env value keeps working.
CONFIG_FILE="${AMNEZIA_CONFIG_FILE:-/amnezia_config/wg0.conf}"
mkdir -p /etc/amnezia/amneziawg
if [[ -s "${CONFIG_FILE}" ]]; then
  log INFO "Using AmneziaWG config from file ${CONFIG_FILE}"
  cp "${CONFIG_FILE}" /etc/amnezia/amneziawg/wg0.conf
elif [[ -n "${WG_CONFIG:-}" ]]; then
  log INFO "Decoding AmneziaWG config from env WG_CONFIG (legacy)"
  echo "${WG_CONFIG}" | base64 -d > /etc/amnezia/amneziawg/wg0.conf
else
  log ERROR "No config: neither ${CONFIG_FILE} nor WG_CONFIG env"; exit 1
fi
chmod 600 /etc/amnezia/amneziawg/wg0.conf
grep -q '\[Interface\]' /etc/amnezia/amneziawg/wg0.conf || { log ERROR "Missing [Interface]"; exit 1; }
# Strip ::/0 — IPv6 disabled in container (disable_ipv6=1 in docker-compose sysctls)
# BusyBox sed: use -e for each expression (no semicolons), no \s
sed -i \
  -e 's|, ::/0||g' \
  -e 's|,::/0||g' \
  -e 's|::/0, ||g' \
  -e 's|::/0,||g' \
  /etc/amnezia/amneziawg/wg0.conf
log INFO "IPv6 AllowedIPs stripped"
# awg-quick calls sysctl internally but /proc/sys is read-only in container
# value already set via docker-compose sysctls — override sysctl with no-op wrapper
mkdir -p /tmp/bin
printf '#!/bin/sh\nexit 0\n' > /tmp/bin/sysctl
chmod +x /tmp/bin/sysctl
export PATH="/tmp/bin:$PATH"
grep -qE '^(Jc|Jmin|Jmax|S1|S2|H1|H4|I1|I2)' /etc/amnezia/amneziawg/wg0.conf && log INFO "AmneziaWG obfuscation fields detected"
# openresolv in alpine 3.24 does not touch the Docker-written /etc/resolv.conf (signature mismatch).
# -u replaces the file, so only when the tunnel sets its own DNS: otherwise the container loses DNS
if grep -qiE '^[[:space:]]*DNS[[:space:]]*=' /etc/amnezia/amneziawg/wg0.conf; then resolvconf -u; fi
log INFO "Starting tunnel via awg-quick (userspace amneziawg-go)"
awg-quick up wg0 || { log ERROR "awg-quick up failed"; exit 1; }
sleep 2
ip link show wg0 &>/dev/null || { log ERROR "wg0 not present"; exit 1; }
ADDR=$(ip addr show wg0 | grep 'inet ' | awk '{print $2}' || echo unknown)
log INFO "Tunnel UP — addr=${ADDR}"
# hev-socks5-server connects wherever the container routes, and awg-quick keeps the connected Docker
# subnets in the main table: a gateway client could reach the neighbours' APIs. New connections to private
# and special ranges are refused unless they go into the tunnel or to lo (Docker DNS 127.0.0.11).
# Replies to the manager's connections and checks pass as ESTABLISHED; the tunnel's own packets carry its fwmark.
# Rules live in the container netns and survive the tunnel restart below; set -e: no filter, no SOCKS server.
FWMARK=$(awg show wg0 fwmark 2>/dev/null || echo off)
egress_filter() {
  local ipt=$1 net; shift
  "$ipt" -N GW_EGRESS 2>/dev/null || "$ipt" -F GW_EGRESS
  "$ipt" -A GW_EGRESS -o lo -j RETURN
  "$ipt" -A GW_EGRESS -o wg0 -j RETURN
  "$ipt" -A GW_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  if [[ "${FWMARK}" != off ]]; then "$ipt" -A GW_EGRESS -m mark --mark "${FWMARK}" -j RETURN; fi
  for net in "$@"; do "$ipt" -A GW_EGRESS -d "${net}" -j REJECT; done
  "$ipt" -C OUTPUT -j GW_EGRESS 2>/dev/null || "$ipt" -I OUTPUT 1 -j GW_EGRESS
}
egress_filter iptables 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 127.0.0.0/8
# no ip6tables means no IPv6 netfilter in the kernel, so no IPv6 traffic to filter
if ip6tables -S OUTPUT >/dev/null 2>&1; then egress_filter ip6tables fc00::/7 fe80::/10
else log WARN "ip6tables unavailable: IPv6 egress filter skipped"; fi
log INFO "Egress filter on: private ranges only via wg0 (fwmark=${FWMARK})"
# Container IP in vpn_external (<VPN_SUBNET_PREFIX>.30.0/24, its client is vpn-manager) is announced
# in BND.ADDR of the UDP ASSOCIATE reply (otherwise the server returns a wildcard)
INTERNAL_IP=$(ip -o -4 addr show | awk -v net="${VPN_SUBNET_PREFIX:-172.22}.30." 'index($4, net) == 1 {print $4}' | cut -d/ -f1 | head -1)
cat > /tmp/socks5.yml << EOF
main:
  workers: 4
  port: 1080
  listen-address: '0.0.0.0'
  udp-port: 1080
  udp-listen-address: '0.0.0.0'
  udp-public-address-v4: '${INTERNAL_IP:-0.0.0.0}'
misc:
  log-level: warn
EOF
log INFO "Starting hev-socks5-server (TCP+UDP) on :1080 (udp-public=${INTERNAL_IP:-none})"
hev-socks5-server /tmp/socks5.yml &
MPID=$!
while true; do
  sleep 30
  kill -0 "${MPID}" 2>/dev/null || { log WARN "hev-socks5-server died"; hev-socks5-server /tmp/socks5.yml & MPID=$!; }
  ip link show wg0 &>/dev/null || { log ERROR "wg0 gone"; awg-quick down wg0 2>/dev/null||true; sleep 2; awg-quick up wg0||exit 1; log INFO "Tunnel restarted"; }
done
