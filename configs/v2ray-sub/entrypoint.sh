#!/bin/sh
# ================================================================
# V2Ray entrypoint with hot-reload support
#
# subscription-manager writes config.json to the shared volume,
# then touches /etc/v2ray/reload to signal a reload.
# inotifywait watches that file and restarts v2ray without
# restarting the container.
#
# One image for vpn-xray and vpn-xray-probe: paths come from env
# XRAY_CONFIG / XRAY_RELOAD (defaults below). Before each (re)start runs
# `run -test`: a broken config does not kill the running process; the result
# goes to <config without .json>.status (ok | error <last line>).
#
# Startup: waits up to 90s for config.json to appear.
# ================================================================
set -e
CONFIG="${XRAY_CONFIG:-/etc/v2ray/config.json}"
RELOAD="${XRAY_RELOAD:-/etc/v2ray/reload}"
STATUS="${CONFIG%.json}.status"

log() {
    # shellcheck disable=SC3028  # Docker sets HOSTNAME in every container
    printf '{"time":"%s","component":"v2ray-sub","container":"%s","msg":"%s"}\n' \
           "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${HOSTNAME}" "$1"
}

V2RAY_PID=""

# The status gets only the last output line, without quotes and control
# characters; the output never goes to the log (the config holds node secrets)
config_ok() {
    if OUT=$(/usr/local/bin/v2ray run -test -c "${CONFIG}" 2>&1); then
        echo ok > "${STATUS}" 2>/dev/null || true
        return 0
    fi
    LAST=$(printf '%s\n' "${OUT}" | tail -n 1 | tr -d '\000-\037"\\' | cut -c1-200)
    printf 'error %s\n' "${LAST}" > "${STATUS}" 2>/dev/null || true
    log "config test FAILED ($(basename "${CONFIG}")) — keeping current process"
    return 1
}

run_v2ray() {
    log "Starting v2ray (config=$(wc -c < "${CONFIG}")b)"
    /usr/local/bin/v2ray run -c "${CONFIG}" &
    V2RAY_PID=$!
    log "V2Ray started pid=${V2RAY_PID}"
}

start_v2ray() {
    if [ ! -f "${CONFIG}" ]; then
        log "$(basename "${CONFIG}") not found — waiting up to 90s..."
        WAITED=0
        while [ ! -f "${CONFIG}" ] && [ "${WAITED}" -lt 90 ]; do
            sleep 3
            WAITED=$((WAITED + 3))
        done
        if [ ! -f "${CONFIG}" ]; then
            log "ERROR: $(basename "${CONFIG}") still missing after 90s — exiting"
            exit 1
        fi
    fi
    # broken config at startup: do not start the process, wait for the next reload
    config_ok || return 0
    run_v2ray
}

stop_v2ray() {
    if [ -n "${V2RAY_PID}" ] && kill -0 "${V2RAY_PID}" 2>/dev/null; then
        log "Stopping v2ray pid=${V2RAY_PID}"
        kill -TERM "${V2RAY_PID}" 2>/dev/null || true
        wait "${V2RAY_PID}" 2>/dev/null || true
        V2RAY_PID=""
        log "V2Ray stopped"
    fi
}

# Graceful shutdown on SIGTERM
trap 'log "SIGTERM received"; stop_v2ray; exit 0' TERM INT

start_v2ray

# Hot-reload loop
while true; do
    # Wait for the trigger (60s timeout also catches a v2ray crash). No trigger
    # file → watch the directory for it: inotifywait on a missing file exits
    # at once and the loop would spin
    if [ ! -f "${RELOAD}" ]; then
        inotifywait -qq -t 60 -e close_write,create,moved_to "$(dirname "${RELOAD}")" 2>/dev/null || true
    fi

    # Check if v2ray is still running (it may have crashed)
    if [ -n "${V2RAY_PID}" ] && ! kill -0 "${V2RAY_PID}" 2>/dev/null; then
        log "V2Ray process died unexpectedly — restarting"
        V2RAY_PID=""
        start_v2ray
        continue
    fi

    # Reload was triggered
    if [ -f "${RELOAD}" ]; then
        TRIGGER_TIME=$(cat "${RELOAD}" 2>/dev/null || echo "unknown")
        log "Reload triggered at ${TRIGGER_TIME} — reloading V2Ray"
        if config_ok; then
            stop_v2ray
            sleep 1
            run_v2ray
        fi
        # Clear the trigger to avoid double-reload; if removal fails, do not spin
        rm -f "${RELOAD}" 2>/dev/null || sleep 60
    fi
done
