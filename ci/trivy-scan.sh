#!/bin/sh
# Trivy scan of one image: fixable HIGH/CRITICAL vulnerabilities, secrets, an end-of-life
# base OS or an undetected OS fail it. Full report: trivy-<name>.txt in the current directory.
# Usage (from the repository root, needs Docker): ci/trivy-scan.sh <image> <name>
set -u
# renovate: datasource=docker depName=aquasec/trivy
TRIVY=0.77.0
img=$1; name=$2; out="trivy-$name.txt"
mkdir -p "$HOME/.cache/trivy"
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$HOME/.cache/trivy:/root/.cache/trivy" \
  -v "$PWD/.trivyignore:/trivyignore:ro" "aquasec/trivy:$TRIVY" image --no-progress --ignorefile /trivyignore \
  --scanners vuln,secret --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "$img" > "$out" 2>&1
rc=$?
if grep -q 'no longer supported' "$out"; then echo "$name: base OS is end of life"; rc=1; fi
# socket-proxy is built on scratch: a Go binary only, no OS packages to detect
if [ "$name" != socket-proxy ] && ! grep -q 'Detected OS' "$out"; then echo "$name: OS not detected, OS packages not scanned"; rc=1; fi
echo "== $name: $(grep -E '^Total:' "$out" | tr '\n' ' ')"
grep -E '(HIGH|CRITICAL)' "$out" | grep -v '^Total' | cut -c1-110
exit $rc
