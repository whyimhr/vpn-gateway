#!/bin/sh
# Test for entrypoint.sh: stub xray, no network. Needs root (the stub goes
# to /usr/local/bin) and inotify-tools, so run it only in a throwaway container:
#   tar -cf - -C configs v2ray-sub | docker run --rm -i <image with inotify-tools> sh -c \
#     'mkdir /c && tar -C /c -xf - && sh /c/v2ray-sub/tests/test_entrypoint.sh'
# Against another file: EP=/c/v2ray-sub/entrypoint.sh.bak
# Exit code: 0 — all checks passed, 1 — some failed.
DIR=$(cd "$(dirname "$0")/.." && pwd)
EP="${EP:-${DIR}/entrypoint.sh}"
FAIL=0
ok()  { echo "OK   $1"; }
bad() { echo "FAIL $1"; FAIL=1; }
chk() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

chk "sh -n" "sh -n '${EP}'"
if command -v shellcheck >/dev/null 2>&1; then
    # SC3028: Docker sets HOSTNAME in the container via env
    chk "shellcheck -S warning" "shellcheck -s sh -S warning -e SC3028 '${EP}'"
fi

mkdir -p /etc/v2ray /tmp/t
# stub: run -test fails if the config contains BAD; run -c is a long-lived process,
# its PID goes to /tmp/t/pid.<config name>
cat > /usr/local/bin/v2ray <<'EOF'
#!/bin/sh
echo "$*" >> /tmp/t/calls
if [ "$2" = "-test" ]; then
    if grep -q BAD "$4"; then echo "loading config"; printf 'Failed: "uuid"\tSECRETVALUE bad\n'; exit 23; fi
    echo "Configuration OK"; exit 0
fi
echo $$ > "/tmp/t/pid.$(basename "$3")"
exec sleep 1000
EOF
chmod +x /usr/local/bin/v2ray
# inotifywait call counter: catches a spinning loop
REAL=$(command -v inotifywait)
cat > /usr/local/bin/inotifywait <<EOF
#!/bin/sh
echo x >> /tmp/t/inotify.\${XRAY_CONFIG##*/}
exec ${REAL} "\$@"
EOF
chmod +x /usr/local/bin/inotifywait
pid_of() { cat "/tmp/t/pid.$1" 2>/dev/null; }

# 1. Default paths
echo '{}' > /etc/v2ray/config.json
HOSTNAME=t sh "${EP}" > /tmp/t/ep1.log 2>&1 &
EP1=$!
sleep 2
chk "defaults: run -c /etc/v2ray/config.json" "grep -q -- 'run -c /etc/v2ray/config.json' /tmp/t/calls"
P1=$(pid_of config.json)
chk "defaults: process started" "[ -n '${P1}' ] && kill -0 '${P1}'"

# 2. No spinning loop while there is no trigger file
: > /tmp/t/inotify.; sleep 3
N=$(wc -l < /tmp/t/inotify.)
chk "no spinning loop (inotifywait calls in 3 s: ${N})" "[ '${N}' -le 2 ]"

# 3. Broken config: -test fails → old process stays alive, status error, no secrets in the log
echo BAD > /etc/v2ray/config.json; date > /etc/v2ray/reload; sleep 3
chk "broken config: same process" "[ \"\$(pid_of config.json)\" = '${P1}' ] && kill -0 '${P1}'"
chk "broken config: config.status = error" "grep -q '^error ' /etc/v2ray/config.status"
chk "broken config: status has no quotes/tabs" "! grep -q '[\"	]' /etc/v2ray/config.status"
chk "broken config: -test output not in the log" "! grep -q SECRETVALUE /tmp/t/ep1.log"
chk "broken config: trigger removed" "[ ! -f /etc/v2ray/reload ]"

# 4. Valid config → restart, status ok
echo '{}' > /etc/v2ray/config.json; date > /etc/v2ray/reload; sleep 4
P2=$(pid_of config.json)
chk "valid config: new process" "[ -n '${P2}' ] && [ '${P2}' != '${P1}' ] && kill -0 '${P2}'"
chk "valid config: config.status = ok" "[ \"\$(cat /etc/v2ray/config.status)\" = ok ]"

# 5. Probe mode: own paths; the vpn-xray trigger does not affect it and vice versa
echo '{}' > /etc/v2ray/probe.json
XRAY_CONFIG=/etc/v2ray/probe.json XRAY_RELOAD=/etc/v2ray/probe.reload HOSTNAME=p sh "${EP}" > /tmp/t/ep2.log 2>&1 &
EP2=$!
sleep 2
PP1=$(pid_of probe.json)
chk "probe: run -c probe.json" "[ -n '${PP1}' ] && kill -0 '${PP1}'"
date > /etc/v2ray/reload; sleep 4
chk "probe: vpn-xray reload does not restart the probe" "[ \"\$(pid_of probe.json)\" = '${PP1}' ]"
P3=$(pid_of config.json)
date > /etc/v2ray/probe.reload; sleep 4
chk "probe: probe.reload restarts the probe" "[ \"\$(pid_of probe.json)\" != '${PP1}' ]"
chk "probe: vpn-xray not restarted" "[ \"\$(pid_of config.json)\" = '${P3}' ]"
chk "probe: probe.status = ok" "[ \"\$(cat /etc/v2ray/probe.status 2>/dev/null)\" = ok ]"

# 6. Broken config at startup: process not started, container keeps running
rm -f /tmp/t/pid.bad.json; echo BAD > /etc/v2ray/bad.json
XRAY_CONFIG=/etc/v2ray/bad.json XRAY_RELOAD=/etc/v2ray/bad.reload HOSTNAME=b sh "${EP}" > /tmp/t/ep3.log 2>&1 &
EP3=$!
sleep 2
chk "broken at startup: xray not started, entrypoint alive" "[ ! -f /tmp/t/pid.bad.json ] && kill -0 '${EP3}'"

kill -TERM "${EP1}" "${EP2}" "${EP3}" 2>/dev/null; sleep 1
[ "${FAIL}" -eq 0 ] && echo "ALL OK" || echo "SOME FAILED"
exit "${FAIL}"
