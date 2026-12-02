#!/bin/bash
# ================================================================
# VPN Router — transparent namespace egress through the vpn-manager SOCKS5
# ================================================================
# Modes (ROUTER_MODE):
#   redsocks (default) — TCP only: iptables REDIRECT → redsocks.
#   tun                — TCP and UDP, including DNS: TUN + policy routing → hev-socks5-tunnel,
#                        UDP via UDP ASSOCIATE. Requires NET_ADMIN and /dev/net/tun.
# ROUTER_BYPASS_CIDRS: comma-separated public ranges that always bypass the tunnel (empty by default).
# ROUTER_NO_BYPASS=1: no ROUTER_BYPASS_CIDRS and no exclusion-list bypass — everything goes into the tunnel;
#   for sidecars on internal-only networks where bypassed traffic has nowhere to go. Hard override:
#   the manager policy cannot lift it.
# POLICY: the router polls GET /policy on vpn-manager in the background — client group (UI rule,
# otherwise the default group), "no bypass" and the group's exclusion CIDRs — and applies it
# without a restart: ipset in redsocks mode, ip rule in tun mode.
# VPN_CLIENT_ID — optional client label: sent as the SOCKS5 username, password is not checked.
# VPN_CLIENT_FULL_PROTECTION=1 — full client protection: the manager routes the client only to a
#   group with UDP required and no exclusions; in any other group it refuses connections (ERROR in log).
# ================================================================
set -euo pipefail

SOCKS5_HOST="${VPN_SOCKS5_HOST:-172.22.31.2}"
SOCKS5_PORT="${VPN_SOCKS5_PORT:-1080}"
REDSOCKS_PORT=12345
CLIENT_ID="${VPN_CLIENT_ID:-}"
FULL_PROTECTION="${VPN_CLIENT_FULL_PROTECTION:-}"
POLICY_URL="${POLICY_URL:-http://${SOCKS5_HOST}:9091/policy}"
POLICY_INTERVAL="${POLICY_INTERVAL:-60}"
BYPASS_SET="vpn_bypass"
BYPASS_PREF=1000   # tun: pref of bypass rules — the router finds its own rules by it; must sort before "all to tun" (32765)
# Internal subnets the app may open connections to (NAS, LAN): comma-separated
ALLOW_CIDRS="${ROUTER_ALLOW_CIDRS:-}"
MODE="${ROUTER_MODE:-redsocks}"
NO_BYPASS="${ROUTER_NO_BYPASS:-0}"
TUN_NAME=tun0
ROUTE_TABLE=20
SOCKS_MARK=438   # hev marks its SOCKS5 sockets with this: loop protection and pass-through in EGRESS
PRIVATE_NETS="0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4"
IFS=', ' read -ra BYPASS_CIDRS <<< "${ROUTER_BYPASS_CIDRS:-}"

log() { echo "[vpn-router] $(date -u +%H:%M:%S) $*"; }

case "${MODE}" in redsocks|tun) ;; *) log "ERROR: ROUTER_MODE=${MODE}: must be redsocks or tun"; exit 1 ;; esac
# same regex as LABEL_RE in vpn-manager: the manager would reject an invalid label anyway
if [ -n "${CLIENT_ID}" ] && ! [[ "${CLIENT_ID}" =~ ^[a-z][a-z0-9_-]{0,31}$ ]]; then
  log "ERROR: VPN_CLIENT_ID=${CLIENT_ID}: must be a lowercase latin letter followed by up to 31 of a-z 0-9 _ -"; exit 1
fi
case "${FULL_PROTECTION}" in ''|0|1) ;; *) log "ERROR: VPN_CLIENT_FULL_PROTECTION=${FULL_PROTECTION}: must be 0 or 1"; exit 1 ;; esac
[ -n "${EXCLUSIONS_URL:-}" ] && log "WARN: EXCLUSIONS_URL is no longer used: exclusions come from ${POLICY_URL}"
[ -n "${VPN_GROUP_PORT:-}" ] && log "WARN: VPN_GROUP_PORT is no longer used: the group comes from the UI rule, the port from VPN_SOCKS5_PORT"
log "Starting VPN Router (${MODE}) → socks5://${SOCKS5_HOST}:${SOCKS5_PORT}, client=${CLIENT_ID:-none}, no-bypass=${NO_BYPASS}, full-protection=${FULL_PROTECTION:-0}"

# ── Client policy ───────────────────────────────────────────────────────────
# The manager may still be down (e.g. after a server reboot): until the first answer, retry
# every 3 s with all traffic via VPN except ROUTER_BYPASS_CIDRS. 503 or a network failure — keep previous policy.
# Apply: redsocks — a new ipset is filled separately and swapped with the live one;
# tun — own rules (pref BYPASS_PREF) are removed and re-added, private nets and fwmark untouched.
# Apply failure — bypasses removed, everything into the tunnel.
apply_redsocks() { # apply_redsocks <no_bypass> [CIDR…]
  local nb=$1 cidr; shift
  if ipset create ${BYPASS_SET}_new hash:net -exist && ipset flush ${BYPASS_SET}_new; then
    if [ "${nb}" = 0 ]; then
      for cidr in "${BYPASS_CIDRS[@]}"; do ipset add ${BYPASS_SET}_new "${cidr}" -exist || return 1; done
      for cidr; do
        ipset add ${BYPASS_SET}_new "${cidr}" -exist 2>/dev/null || log "WARN: skipped invalid CIDR from policy: ${cidr}"
      done
    fi
    ipset swap ${BYPASS_SET}_new ${BYPASS_SET} && ipset destroy ${BYPASS_SET}_new && return 0
  fi
  ipset flush ${BYPASS_SET}; return 1
}
apply_tun() { # apply_tun <no_bypass> [CIDR…]
  local nb=$1 cidr; shift
  while ip -4 rule del pref ${BYPASS_PREF} 2>/dev/null; do :; done
  [ "${nb}" = 0 ] || return 0
  for cidr in "${BYPASS_CIDRS[@]}"; do ip -4 rule add to "${cidr}" table main pref ${BYPASS_PREF} || return 1; done
  for cidr; do
    ip -4 rule add to "${cidr}" table main pref ${BYPASS_PREF} 2>/dev/null || log "WARN: skipped invalid CIDR from policy: ${cidr}"
  done
}
policy_loop() {
  set +e   # the background loop must not die from set -e
  local q body applied="" polled=0 down=0 k v group nb err ref refused=0
  local -a cidrs
  q="${POLICY_URL}$(case "${POLICY_URL}" in *\?*) echo '&' ;; *) echo '?' ;; esac)mode=${MODE}${CLIENT_ID:+&client=${CLIENT_ID}}"
  [ "${FULL_PROTECTION}" = 1 ] && q="${q}&full_protection=1"
  if [ "${MODE}" = tun ]; then   # after route.sh: auto-pref of its rules is computed from existing ones
    until [ -f /success ]; do sleep 1; done
    [ "${NO_BYPASS}" = 1 ] || apply_tun 0 || log "ERROR: ROUTER_BYPASS_CIDRS bypass not installed"
  fi
  while true; do
    if body="$(wget -O- --timeout=8 "${q}" 2>/tmp/policy.err)"; then
      polled=1; down=0; group=""; nb=1; ref=0; cidrs=()
      while IFS='=' read -r k v; do
        case "${k}" in group) group=${v} ;; no_bypass) nb=${v} ;; refused) ref=${v} ;; cidr) cidrs+=("${v}") ;; esac
      done <<< "${body}"
      [ "${nb}" = 0 ] || nb=1   # unknown value — no bypass
      # full-protection client in a group without UDP required — the manager refuses its connections
      [ "${ref}" = 1 ] && [ "${refused}" != 1 ] && log "ERROR: manager refuses this client: group without UDP required"
      refused=${ref}
      if [ -z "${group}" ]; then
        log "WARN: policy answer without group=, keeping previous policy"
      elif [ "${body}" != "${applied}" ]; then
        if [ "${NO_BYPASS}" = 1 ]; then
          log "Policy: group=${group}, no_bypass=${nb}, ${#cidrs[@]} CIDR — not applied: ROUTER_NO_BYPASS=1"
          applied=${body}
        elif "apply_${MODE}" "${nb}" "${cidrs[@]}"; then
          log "Policy: group=${group}, no_bypass=${nb}, ${#cidrs[@]} CIDR (${MODE})"
          applied=${body}
        else
          log "ERROR: policy not applied — bypasses removed, everything into the tunnel"
        fi
      fi
    elif grep -q 'HTTP/[0-9.]* 403' /tmp/policy.err; then
      polled=1
      log "ERROR: label ${CLIENT_ID:-(address)} rejected by manager (invalid or bound to another address), keeping previous policy"
    else
      err="$(grep -o 'HTTP/[0-9.]* [0-9]*' /tmp/policy.err | head -n1)"
      [ "${down}" = 1 ] || log "WARN: policy unavailable (${POLICY_URL}: ${err:-no response}), keeping previous policy"
      down=1
    fi
    if [ "${polled}" = 1 ]; then sleep "${POLICY_INTERVAL}"; else sleep 3; fi
  done
}

# ── Egress to internal networks ─────────────────────────────────────────────
# The app behind the router is untrusted: new connections to private ranges are
# rejected, except SOCKS5, the vpn-manager policy port and ROUTER_ALLOW_CIDRS. Replies to
# inbound traffic (NPM, LAN clients) pass as ESTABLISHED, their addresses are not needed.
# redsocks: VPN-bound traffic arrives here already redirected to lo (nat OUTPUT runs before filter).
# tun: hev sockets to SOCKS5 (TCP and UDP relay) carry SOCKS_MARK; an app without NET_ADMIN
# cannot set a mark.
egress_filter() {
  local pol POL_HOST POL_PORT cidr allow
  pol="${POLICY_URL#*://}"; pol="${pol%%/*}"
  POL_HOST="${pol%%:*}"; POL_PORT="${pol##*:}"
  [ "${POL_PORT}" = "${pol}" ] && POL_PORT=80
  iptables -N EGRESS 2>/dev/null || iptables -F EGRESS
  iptables -A EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A EGRESS -o lo -j ACCEPT
  [ "${MODE}" = tun ] && iptables -A EGRESS -m mark --mark ${SOCKS_MARK} -j ACCEPT
  iptables -A EGRESS -p tcp -d "${SOCKS5_HOST}" --dport "${SOCKS5_PORT}" -j ACCEPT
  iptables -A EGRESS -p tcp -d "${POL_HOST}" --dport "${POL_PORT}" -j ACCEPT
  IFS=', ' read -ra allow <<< "${ALLOW_CIDRS}"
  for cidr in "${allow[@]}"; do
    iptables -A EGRESS -d "${cidr}" -j ACCEPT
  done
  for cidr in 10.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16; do
    iptables -A EGRESS -d "${cidr}" -j REJECT
  done
  iptables -C OUTPUT -j EGRESS 2>/dev/null || iptables -A OUTPUT -j EGRESS
  # IPv6: network neighbours are also reachable via link-local; ip6tables may fail on networks without IPv6
  if ip6tables -N EGRESS 2>/dev/null || ip6tables -F EGRESS 2>/dev/null; then
    ip6tables -A EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip6tables -A EGRESS -o lo -j ACCEPT
    ip6tables -A EGRESS -d fc00::/7 -j REJECT
    ip6tables -A EGRESS -d fe80::/10 -j REJECT
    ip6tables -C OUTPUT -j EGRESS 2>/dev/null || ip6tables -A OUTPUT -j EGRESS
  else
    log "WARN: ip6tables unavailable, IPv6 filter not installed"
  fi
}

# ── tun mode: hev-socks5-tunnel ─────────────────────────────────────────────
if [ "${MODE}" = tun ]; then
  # rp_filter breaks the asymmetric tun0↔eth0 path
  sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
  sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
  # label = username; hev sends a password with it, the manager does not check it
  AUTH_HEV=""
  [ -n "${CLIENT_ID}" ] && AUTH_HEV="$(printf "  username: '%s'\n  password: 'x'" "${CLIENT_ID}")"
  cat > /hs5t.yml << EOF
tunnel:
  name: '${TUN_NAME}'
  mtu: 8500
  ipv4: '198.18.0.1'
  post-up-script: '/route.sh'
socks5:
  address: '${SOCKS5_HOST}'
  port: ${SOCKS5_PORT}
  udp: 'udp'
  mark: ${SOCKS_MARK}
${AUTH_HEV}
misc:
  log-file: stderr
  log-level: warn
EOF
  # Policy routing once tun is up. An ip rule without pref gets a lower pref than the
  # previous one and is checked earlier. Bypasses (ROUTER_BYPASS_CIDRS, exclusions) are added by policy_loop
  # with pref BYPASS_PREF — lower than any rule here except fwmark.
  {
    echo '#!/bin/sh'
    echo 'set -e'
    echo "ip route add default dev ${TUN_NAME} table ${ROUTE_TABLE}"
    echo "ip rule add to 0.0.0.0/0 table ${ROUTE_TABLE}"
    for net in ${PRIVATE_NETS}; do echo "ip rule add to ${net} table main"; done
    echo "ip rule add fwmark ${SOCKS_MARK} table main pref 1"
    echo 'echo ok > /success'
    echo "echo '[vpn-router] tun routes applied (${TUN_NAME}, table ${ROUTE_TABLE})'"
  } > /route.sh
  chmod +x /route.sh
  egress_filter
  log "egress filter applied (allow: ${ALLOW_CIDRS:-none})"
  [ "${NO_BYPASS}" = 1 ] && log "no-bypass: ROUTER_BYPASS_CIDRS and exclusion-list traffic go into the tunnel"
  policy_loop &
  log "Launching hev-socks5-tunnel (${TUN_NAME}, TCP+UDP)"
  exec hev-socks5-tunnel /hs5t.yml
fi

# ── redsocks mode: TCP only ─────────────────────────────────────────────────
# redsocks offers method 0x02 only when both login and password are set; the manager does not check the password
AUTH_RS=""
[ -n "${CLIENT_ID}" ] && AUTH_RS="$(printf '    login      = "%s";\n    password   = "x";' "${CLIENT_ID}")"
cat > /etc/redsocks.conf << EOF
base {
    log_debug = off;
    log_info  = on;
    log       = "stderr";
    daemon    = off;
    redirector = iptables;
    // default 128: on hitting the limit redsocks stops accepting and never resumes on its own
    redsocks_conn_max = 4096;
    rlimit_nofile     = 16384;
}
redsocks {
    local_ip   = 127.0.0.1;
    local_port = ${REDSOCKS_PORT};
    ip         = ${SOCKS5_HOST};
    port       = ${SOCKS5_PORT};
    type       = socks5;
${AUTH_RS}
}
EOF

# iptables: redirect all TCP (except RFC1918 + local + bypass set) → redsocks
iptables -t nat -N REDSOCKS 2>/dev/null || iptables -t nat -F REDSOCKS
for net in ${PRIVATE_NETS}; do
  iptables -t nat -A REDSOCKS -d "${net}" -j RETURN
done
if [ "${NO_BYPASS}" != 1 ]; then
  # ipset (hash:net): ROUTER_BYPASS_CIDRS and policy exclusions → one match-set rule takes all ranges
  # out of the VPN; cheaper than many -d … -j RETURN rules on large lists (~100+ CIDRs).
  # ROUTER_BYPASS_CIDRS are in the set so that no_bypass=1 from the policy removes them together with exclusions.
  ipset create ${BYPASS_SET} hash:net -exist
  ipset flush  ${BYPASS_SET}
  for cidr in "${BYPASS_CIDRS[@]}"; do
    ipset add ${BYPASS_SET} "${cidr}" -exist || { log "ERROR: ROUTER_BYPASS_CIDRS: invalid CIDR ${cidr}"; exit 1; }
  done
  # bypass rule BEFORE the catch-all REDIRECT (otherwise traffic hits the proxy first)
  iptables -t nat -A REDSOCKS -m set --match-set ${BYPASS_SET} dst -j RETURN
fi

# Everything else → through the proxy
iptables -t nat -A REDSOCKS -p tcp -j REDIRECT --to-ports ${REDSOCKS_PORT}
iptables -t nat -A OUTPUT    -p tcp -j REDSOCKS
iptables -t nat -A PREROUTING -p tcp -j REDSOCKS

egress_filter
log "iptables rules applied (SOCKS5 port: ${SOCKS5_PORT}, bypass: $([ "${NO_BYPASS}" = 1 ] && echo none || echo "${ROUTER_BYPASS_CIDRS:-none}"), egress allow: ${ALLOW_CIDRS:-none})"
policy_loop &
log "Starting redsocks on :${REDSOCKS_PORT}"
exec redsocks -c /etc/redsocks.conf
