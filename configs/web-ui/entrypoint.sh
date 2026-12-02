#!/bin/sh
# ================================================================
# web-ui entrypoint: substitutes MANAGER_IP/PORT + SUB_MANAGER_IP/PORT
# and INTERNAL_NET into nginx.conf.template, then starts nginx.
# Basic Auth is handled by the reverse proxy — not by this nginx.
# ================================================================
set -e

MANAGER_IP="${MANAGER_IP:-172.22.33.2}"
MANAGER_PORT="${MANAGER_PORT:-9091}"
SUB_MANAGER_IP="${SUB_MANAGER_IP:-172.22.33.4}"
SUB_MANAGER_PORT="${SUB_MANAGER_PORT:-9092}"
INTERNAL_NET="${INTERNAL_NET:-172.22.31.0/24}"

sed \
  -e "s|##MANAGER_IP##|${MANAGER_IP}|g" \
  -e "s|##MANAGER_PORT##|${MANAGER_PORT}|g" \
  -e "s|##SUB_MANAGER_IP##|${SUB_MANAGER_IP}|g" \
  -e "s|##SUB_MANAGER_PORT##|${SUB_MANAGER_PORT}|g" \
  -e "s|##INTERNAL_NET##|${INTERNAL_NET}|g" \
  /etc/nginx/nginx.conf.template > /tmp/nginx.conf

echo "[web-ui] nginx config generated (manager=http://${MANAGER_IP}:${MANAGER_PORT} sub=http://${SUB_MANAGER_IP}:${SUB_MANAGER_PORT})"

exec nginx -c /tmp/nginx.conf -g 'daemon off;'
