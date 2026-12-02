#!/bin/sh
# Smoke: run the UI image with the mock API under tight limits, check the page and the mock API.
# Usage: ci/smoke.sh <local image> (in the build job, no secrets there)
set -eu
c=$(docker run -d --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 128m --pids-limit 100 "$1")
trap 'docker rm -f "$c" >/dev/null 2>&1' EXIT
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if docker exec "$c" wget -qO- http://127.0.0.1:8080/ | grep -q '<title>VPN Gateway</title>' \
    && docker exec "$c" wget -qO- http://127.0.0.1:8080/subscriptions | grep -q 'demo-slot'; then echo "smoke ok"; exit 0; fi
  sleep 1
done
echo "smoke FAILED, container log:"; docker logs "$c"; exit 1
