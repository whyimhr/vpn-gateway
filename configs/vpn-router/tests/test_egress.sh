#!/bin/sh
# Tests the egress filter, tun mode, no-bypass and client policy on real iptables
# and routes: needs Docker on the host.
#   sh configs/vpn-router/tests/test_egress.sh
# A network with a "peer" (like another container on proxy), a GET /policy mock at the vpn-manager
# address, routers and "apps" in their netns.
# Exit code: 0 — all checks passed, 1 — failures.
set -u
DIR=$(cd "$(dirname "$0")/.." && pwd)
P="vgr-egress-$$"
IMG="${IMG:-$P}"
NET="$P"
FAIL=0
ok()  { echo "OK   $1"; }
bad() { echo "FAIL $1"; FAIL=1; }

cleanup() {
    docker rm -f "$P-peer" "$P-pol" "$P-r1" "$P-a1" "$P-r2" "$P-a2" "$P-r3" "$P-a3" "$P-r4" "$P-r5" "$P-bad" "$P-bad2" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
    [ "$IMG" = "$P" ] && docker rmi "$IMG" >/dev/null 2>&1
}
trap cleanup EXIT

[ "$IMG" = "$P" ] && { docker build -q -t "$IMG" "$DIR" >/dev/null || exit 1; }
docker network create --subnet 172.30.99.0/24 "$NET" >/dev/null || exit 1

serve='while true; do echo ok | nc -l -p 8080; done'
# peer: listens on 8080, like a service not behind the router
docker run -d --name "$P-peer" --network "$NET" --ip 172.30.99.10 --entrypoint sh "$IMG" -c "$serve" >/dev/null

# GET /policy mock at the vpn-manager address: body from /tmp/p, status from /tmp/s, requests to /tmp/req.
# Content-Length: so wget does not wait for nc to close the connection
pol='printf "group=group_0\nno_bypass=0\ncidr=203.0.113.0/24\ncidr=bad\n" > /tmp/p; echo "200 OK" > /tmp/s
while true; do b=$(cat /tmp/p); s=$(cat /tmp/s)
printf "HTTP/1.0 %s\r\nContent-Type: text/plain\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s" "$s" "${#b}" "$b" | nc -l -p 9091 >> /tmp/req
done'
docker run -d --name "$P-pol" --network "$NET" --ip 172.30.99.2 --entrypoint sh "$IMG" -c "$pol" >/dev/null
set_policy() { docker exec "$P-pol" sh -c "printf '$1' > /tmp/p.new && mv /tmp/p.new /tmp/p"; }

# router; SOCKS5 is unreachable, which does not affect the filter. Legacy EXCLUSIONS_URL and VPN_GROUP_PORT — warning only
start_router() { # name ip [ROUTER_ALLOW_CIDRS [-e …]]
    n=$1; ip=$2; allow=${3:-}; shift 2; [ $# -gt 0 ] && shift
    docker run -d --name "$n" --network "$NET" --ip "$ip" --cap-add NET_ADMIN --cap-add NET_RAW \
        -e VPN_SOCKS5_HOST=172.30.99.2 -e EXCLUSIONS_URL=http://172.30.99.4:9092/x \
        -e ROUTER_ALLOW_CIDRS="$allow" "$@" "$IMG" >/dev/null
}
start_router "$P-r1" 172.30.99.21 "" -e VPN_GROUP_PORT=1081
start_router "$P-r2" 172.30.99.22 "10.9.0.0/16, 172.30.99.0/24"
start_router "$P-r5" 172.30.99.25 "" -e VPN_CLIENT_ID=rs-test -e POLICY_INTERVAL=2 -e VPN_CLIENT_FULL_PROTECTION=1 \
    -e ROUTER_BYPASS_CIDRS=151.101.0.0/16
for r in r1 r2 r5; do
    i=0
    until docker logs "$P-$r" 2>&1 | grep -q 'iptables rules applied'; do
        i=$((i + 1)); [ $i -gt 30 ] && { bad "$r: rules not applied"; docker logs "$P-$r"; exit 1; }
        sleep 1
    done
done
# "apps" in the routers' netns, without NET_ADMIN, listen on 8080
docker run -d --name "$P-a1" --network "container:$P-r1" --entrypoint sh "$IMG" -c "$serve" >/dev/null
docker run -d --name "$P-a2" --network "container:$P-r2" --entrypoint sh "$IMG" -c "$serve" >/dev/null
sleep 1
for c in peer a1 a2; do
    [ "$(docker inspect -f '{{.State.Running}}' "$P-$c")" = true ] || { bad "$c not running"; docker logs "$P-$c"; exit 1; }
done

fetch() { docker exec "$1" sh -c "nc -w 3 $2 8080 </dev/null" 2>/dev/null; }
waitfor() { # seconds command…: wait until the command succeeds
    w=$1; shift
    until "$@" >/dev/null 2>&1; do w=$((w - 1)); [ $w -le 0 ] && return 1; sleep 1; done
}
has_log() { docker logs "$1" 2>&1 | grep -q -- "$2"; }
in_set()  { docker exec "$1" ipset test vpn_bypass "$2" 2>/dev/null; }
via()     { docker exec "$1" ip route get "$2" 2>/dev/null; }
tunvia()  { via "$1" "$2" | grep -q 'dev tun0'; }
asked()   { docker exec "$P-pol" grep -q "GET /policy?$1 " /tmp/req; }

[ "$(fetch "$P-peer" 172.30.99.21)" = ok ] && ok "peer → app: reply passes" \
    || bad "peer → app: no reply"
[ "$(fetch "$P-a1" 172.30.99.10)" = ok ] && bad "app → peer: connection not blocked" \
    || ok "app → peer: blocked"
[ "$(fetch "$P-a2" 172.30.99.10)" = ok ] && ok "ROUTER_ALLOW_CIDRS: app → peer allowed" \
    || bad "ROUTER_ALLOW_CIDRS: app → peer failed"
docker exec "$P-a1" iptables -F EGRESS >/dev/null 2>&1 && bad "app flushed the filter" \
    || ok "app without NET_ADMIN cannot change the filter"
eg=$(docker exec "$P-r1" iptables -S EGRESS)
echo "$eg" | grep -q -- '-d 172.30.99.2/32 -p tcp -m tcp --dport 9091 -j ACCEPT' && ! echo "$eg" | grep -q -- '--dport 9092' \
    && ok "EGRESS: vpn-manager policy port allowed, legacy exclusion list is not" || bad "EGRESS: policy/exclusion-list rules: $eg"
has_log "$P-r1" 'WARN: EXCLUSIONS_URL is no longer used' && ok "EXCLUSIONS_URL: warning in log" \
    || bad "EXCLUSIONS_URL: no warning"
has_log "$P-r1" 'WARN: VPN_GROUP_PORT is no longer used' && echo "$eg" | grep -q -- '-d 172.30.99.2/32 -p tcp -m tcp --dport 1080 -j ACCEPT' \
    && ok "VPN_GROUP_PORT: warning in log, SOCKS5 port stays 1080" || bad "VPN_GROUP_PORT: no warning or port changed: $eg"

# redsocks_conn_max/rlimit_nofile in base: redsocks parsed the config and raised the fd limit
docker exec "$P-r1" pgrep -x redsocks >/dev/null && ok "redsocks running with the config" \
    || { bad "redsocks not running"; docker logs "$P-r1"; }

# ── Policy, redsocks: label, policy CIDRs in ipset
waitfor 20 has_log "$P-r5" 'Policy: group=group_0' || { bad "r5: policy not applied"; docker logs "$P-r5"; }
in_set "$P-r5" 203.0.113.5 && in_set "$P-r5" 151.101.1.1 && ok "redsocks: policy CIDR and ROUTER_BYPASS_CIDRS in ipset" \
    || bad "redsocks: ipset: $(docker exec "$P-r5" ipset list vpn_bypass 2>&1 | tail -n 3)"
has_log "$P-r5" 'WARN: skipped invalid CIDR from policy: bad' && ok "policy: invalid CIDR skipped with WARN" \
    || bad "policy: no WARN about invalid CIDR"
docker exec "$P-r5" grep -q 'login *= "rs-test";' /etc/redsocks.conf && docker exec "$P-r5" pgrep -x redsocks >/dev/null \
    && ok "VPN_CLIENT_ID: login in redsocks.conf, redsocks running" || { bad "VPN_CLIENT_ID: no login or redsocks died"; docker logs "$P-r5"; }
waitfor 20 has_log "$P-r1" 'Policy: group=group_0' && in_set "$P-r1" 203.0.113.5 && ! in_set "$P-r1" 151.101.1.1 \
    && ok "redsocks: no ROUTER_BYPASS_CIDRS — only policy CIDRs bypass" || bad "redsocks: default bypass: $(docker exec "$P-r1" ipset list vpn_bypass 2>&1 | tail -n 3)"
asked 'mode=redsocks&client=rs-test&full_protection=1' && ok "redsocks: /policy request with mode, client and full_protection, no port" \
    || bad "redsocks: no /policy request with label: $(docker exec "$P-pol" grep GET /tmp/req | tail -n 3)"

# ── tun mode: tun0, policy routing, filter; SOCKS5 is unreachable — routes do not depend on it
start_tun() { # name ip [ROUTER_NO_BYPASS]
    docker run -d --name "$1" --network "$NET" --ip "$2" --cap-add NET_ADMIN --device /dev/net/tun \
        -e ROUTER_MODE=tun -e ROUTER_NO_BYPASS="${3:-0}" -e VPN_CLIENT_ID=tun-test -e POLICY_INTERVAL=2 \
        -e ROUTER_BYPASS_CIDRS=151.101.0.0/16 \
        -e VPN_SOCKS5_HOST=172.30.99.2 "$IMG" >/dev/null
}
# Why routes did not come up: hev never reached post-up (tun open/ip), hung there, or route.sh failed
tun_diag() {
    echo "--- diag $1: host kernel $(uname -r), tun module: $(test -d /sys/module/tun && echo loaded || echo absent)"
    docker inspect -f 'state={{.State.Status}} exit={{.State.ExitCode}} restarts={{.RestartCount}}' "$1"
    docker exec "$1" sh -c 'ip -br link; ip rule; ls -l /dev/net/tun /success 2>&1; for p in $(pidof hev-socks5-tunnel); do echo "hev $p: $(cat /proc/$p/status | grep State) wchan=$(cat /proc/$p/wchan)"; done; ps -o pid,stat,args' 2>&1
}
start_tun "$P-r3" 172.30.99.23
start_tun "$P-r4" 172.30.99.24 1
for r in r3 r4; do
    i=0
    until docker exec "$P-$r" test -f /success 2>/dev/null; do
        i=$((i + 1)); [ $i -gt 30 ] && { bad "$r: tun routes not up"; docker logs "$P-$r"; tun_diag "$P-$r"; exit 1; }
        sleep 1
    done
done
docker run -d --name "$P-a3" --network "container:$P-r3" --entrypoint sh "$IMG" -c "$serve" >/dev/null
for r in r3 r4; do   # policy has no_bypass=0: ROUTER_NO_BYPASS=1 from r4's environment wins
    waitfor 20 has_log "$P-$r" 'Policy: group=group_0' || { bad "$r: policy not received"; docker logs "$P-$r"; }
done
via "$P-r3" 1.1.1.1 | grep -q 'dev tun0' && ok "tun: internet (TCP and UDP) goes to tun0" || bad "tun: 1.1.1.1 not via tun0: $(via "$P-r3" 1.1.1.1)"
via "$P-r3" 172.30.99.10 | grep -q 'dev tun0' && bad "tun: neighbour network went to tun0" || ok "tun: private nets bypass the tunnel"
via "$P-r3" 151.101.1.1 | grep -q 'dev tun0' && bad "tun: ROUTER_BYPASS_CIDRS do not bypass the tunnel" || ok "tun: ROUTER_BYPASS_CIDRS bypass the tunnel"
via "$P-r4" 151.101.1.1 | grep -q 'dev tun0' && ok "tun, ROUTER_NO_BYPASS=1: ROUTER_BYPASS_CIDRS through the tunnel" \
    || bad "tun, ROUTER_NO_BYPASS=1: ROUTER_BYPASS_CIDRS bypass the tunnel"
[ "$(fetch "$P-a3" 172.30.99.10)" = ok ] && bad "tun: app → peer not blocked" || ok "tun: app → peer blocked"
docker exec "$P-r3" iptables -S EGRESS | grep -q -- '--mark 0x1b6' \
    && ok "tun: hev sockets to SOCKS5 (mark 438) pass the filter" || bad "tun: no mark rule in EGRESS"
docker exec "$P-r3" pgrep -f hev-socks5-tunnel >/dev/null && ok "tun: hev-socks5-tunnel running" \
    || { bad "tun: hev-socks5-tunnel not running"; docker logs "$P-r3"; }
! tunvia "$P-r3" 203.0.113.5 && docker exec "$P-r3" ip rule show pref 1000 | grep -q 'to 203.0.113.0/24 lookup main' \
    && ok "tun: policy CIDR — ip rule bypasses the tunnel" || bad "tun: bypass rules: $(docker exec "$P-r3" ip rule show)"
docker exec "$P-r3" grep -q "username: 'tun-test'" /hs5t.yml && ok "VPN_CLIENT_ID: username in hs5t.yml" \
    || bad "VPN_CLIENT_ID: no username in hs5t.yml"
asked 'mode=tun&client=tun-test' && ok "tun: /policy request with mode and client" || bad "tun: no /policy request"

# ── Policy change without restart (POLICY_INTERVAL=2)
rs_v2()  { in_set "$P-r5" 198.51.100.5 && ! in_set "$P-r5" 203.0.113.5; }
tun_v2() { ! tunvia "$P-r3" 198.51.100.5 && tunvia "$P-r3" 203.0.113.5; }
rs_v3()  { ! in_set "$P-r5" 151.101.1.1 && ! in_set "$P-r5" 198.51.100.5; }
tun_v3() { tunvia "$P-r3" 151.101.1.1 && tunvia "$P-r3" 198.51.100.5; }
set_policy 'group=group_1\nno_bypass=0\ncidr=198.51.100.0/24\n'
waitfor 15 rs_v2 && ok "redsocks: new CIDR applied, old one removed (ipset swap)" || bad "redsocks: CIDR change not applied"
waitfor 15 tun_v2 && ok "tun: new CIDR applied, old one removed" || bad "tun: CIDR change not applied: $(docker exec "$P-r3" ip rule show)"
set_policy 'group=group_1\nno_bypass=1\n'
waitfor 15 rs_v3 && ok "redsocks: no_bypass=1 — bypass ranges and exclusions into the tunnel" || bad "redsocks: no_bypass=1 not applied"
waitfor 15 tun_v3 && ok "tun: no_bypass=1 — bypass ranges and exclusions into the tunnel" || bad "tun: no_bypass=1 not applied"
# ── refused=1 — ERROR once, on entering that state
set_policy 'group=group_1\nno_bypass=1\nrefused=1\n'
waitfor 15 has_log "$P-r5" 'ERROR: manager refuses this client' && ok "refused=1: ERROR in log" \
    || { bad "refused=1: no ERROR"; docker logs "$P-r5"; }
sleep 5   # two more polls with the same answer
[ "$(docker logs "$P-r5" 2>&1 | grep -c 'ERROR: manager refuses')" = 1 ] && ok "refused=1: ERROR not repeated on every poll" \
    || bad "refused=1: ERROR repeated"
docker exec "$P-pol" sh -c 'echo "403 Forbidden" > /tmp/s'
waitfor 15 has_log "$P-r5" 'ERROR: label rs-test rejected' && docker exec "$P-r5" pgrep -x redsocks >/dev/null \
    && ok "403: ERROR in log, router keeps running" || { bad "403: no ERROR"; docker logs "$P-r5"; }

# ── Invalid label: exit with error before any rules
docker run -d --name "$P-bad" --network "$NET" --cap-add NET_ADMIN -e VPN_CLIENT_ID='Bad!' "$IMG" >/dev/null
stopped() { [ "$(docker inspect -f '{{.State.Running}}' "$1")" = false ]; }
waitfor 10 stopped "$P-bad"
[ "$(docker inspect -f '{{.State.ExitCode}}' "$P-bad")" = 1 ] && has_log "$P-bad" 'ERROR: VPN_CLIENT_ID' \
    && ok "invalid VPN_CLIENT_ID: exits with error" || { bad "invalid VPN_CLIENT_ID: did not exit"; docker logs "$P-bad"; }
docker run -d --name "$P-bad2" --network "$NET" --cap-add NET_ADMIN -e VPN_CLIENT_FULL_PROTECTION=yes "$IMG" >/dev/null
waitfor 10 stopped "$P-bad2"
[ "$(docker inspect -f '{{.State.ExitCode}}' "$P-bad2")" = 1 ] && has_log "$P-bad2" 'ERROR: VPN_CLIENT_FULL_PROTECTION' \
    && ok "invalid VPN_CLIENT_FULL_PROTECTION: exits with error" || { bad "invalid VPN_CLIENT_FULL_PROTECTION: did not exit"; docker logs "$P-bad2"; }

exit $FAIL
