#!/bin/sh
# VPN Gateway installer: downloads the latest release, writes .env and starts the stack.
#
#   curl -fsSL https://whyimhr.github.io/vpn-gateway/install.sh | sh
#
# Settings, passed as environment variables to sh:
#   LAN_BIND_IP=192.0.2.10   address for SOCKS5 1080 and the web UI 8888
#                            (default: the private address of the default-route interface)
#   VPNGW_DIR=/opt/vpn-gateway   install directory (default: ./vpn-gateway)
#   VPNGW_UPDATE=1           update an existing install; .env and data volumes are kept
#
# Example: curl -fsSL https://whyimhr.github.io/vpn-gateway/install.sh | LAN_BIND_IP=192.0.2.10 sh
set -eu

REPO=whyimhr/vpn-gateway
SCRIPT_URL=https://whyimhr.github.io/vpn-gateway/install.sh

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

# RFC 1918 and CGNAT: the UI and SOCKS5 have no authentication and must stay off the internet
is_private() {
  case "$1" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;;
    *) return 1 ;;
  esac
}

check_host() {
  say "Checking the host"
  [ "$(uname -s)" = Linux ] || die "Linux is required (found $(uname -s))"
  for c in curl tar sed; do
    command -v "$c" >/dev/null 2>&1 || die "$c is not installed"
  done
  command -v docker >/dev/null 2>&1 || die "docker is not installed: https://docs.docker.com/engine/install/"
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is missing: install the docker-compose-plugin package"
  docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon: run as root or as a user in the docker group"
  [ -S /var/run/docker.sock ] || die "/var/run/docker.sock not found"
  [ -c /dev/net/tun ] || die "/dev/net/tun is missing: load the tun kernel module (modprobe tun)"
}

latest_tag() {
  curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name": *"\(v[0-9][0-9.]*\)".*/\1/p' | head -n 1
}

download() {
  # $1: archive ref (refs/tags/vX.Y.Z or refs/heads/main), $2: target directory
  say "Downloading $REPO ($1)"
  mkdir -p "$2"
  curl -fsSL "https://github.com/$REPO/archive/$1.tar.gz" | tar -xzf - -C "$2" --strip-components=1
  [ -f "$2/docker-compose.yml" ] || die "the archive has no docker-compose.yml"
}

lan_ip() {
  if [ -n "${LAN_BIND_IP:-}" ]; then
    is_private "$LAN_BIND_IP" || printf 'warning: %s is not a private address; the UI and SOCKS5 have no authentication\n' "$LAN_BIND_IP" >&2
    printf '%s\n' "$LAN_BIND_IP"
    return
  fi
  command -v ip >/dev/null 2>&1 || die "cannot detect the LAN address (no ip command): set LAN_BIND_IP"
  addr=$(ip route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
  [ -n "$addr" ] || die "cannot detect the LAN address: set LAN_BIND_IP"
  is_private "$addr" || die "the default-route address $addr is public; the UI and SOCKS5 have no authentication. Set LAN_BIND_IP to a LAN address"
  printf '%s\n' "$addr"
}

write_env() {
  # $1: directory, $2: LAN address, $3: image tag
  gid=$(stat -c %g /var/run/docker.sock)
  say "Writing .env: LAN_BIND_IP=$2, DOCKER_GID=$gid, VPNGW_IMAGE_TAG=$3"
  umask 077
  sed -e "s|^LAN_BIND_IP=.*|LAN_BIND_IP=$2|" -e "s|^DOCKER_GID=.*|DOCKER_GID=$gid|" "$1/env.template" > "$1/.env.tmp"
  # Network names start with the project name; routers in application stacks expect vpn-gateway_*
  printf '\n# Written by install.sh\nVPNGW_IMAGE_TAG=%s\nCOMPOSE_PROJECT_NAME=vpn-gateway\n' "$3" >> "$1/.env.tmp"
  mv "$1/.env.tmp" "$1/.env"
}

set_tag() {
  # $1: .env file, $2: image tag; replaces the installer's line or appends one
  if grep -q '^VPNGW_IMAGE_TAG=' "$1"; then
    sed "s|^VPNGW_IMAGE_TAG=.*|VPNGW_IMAGE_TAG=$2|" "$1" > "$1.tmp" && cat "$1.tmp" > "$1" && rm -f "$1.tmp"
  else
    printf 'VPNGW_IMAGE_TAG=%s\n' "$2" >> "$1"
  fi
}

start() {
  say "Pulling images"
  (cd "$1" && docker compose pull -q)
  say "Starting the stack"
  (cd "$1" && docker compose up -d)
}

main() {
  check_host
  dir=${VPNGW_DIR:-./vpn-gateway}

  tag=$(latest_tag)
  if [ -n "$tag" ]; then
    ref=refs/tags/$tag
  else
    say "No release found, using main"
    tag=latest
    ref=refs/heads/main
  fi

  if [ -e "$dir/docker-compose.yml" ]; then
    if [ "${VPNGW_UPDATE:-}" != 1 ]; then
      say "$dir already exists; nothing changed"
      echo "    To update it to $tag (.env and data volumes are kept):"
      echo "    curl -fsSL $SCRIPT_URL | VPNGW_DIR=$dir VPNGW_UPDATE=1 sh"
      exit 0
    fi
    [ -f "$dir/.env" ] || die "$dir/.env not found; remove $dir or create .env from env.template"
    download "$ref" "$dir"
    say "Setting VPNGW_IMAGE_TAG=$tag in .env"
    set_tag "$dir/.env" "$tag"
    start "$dir"
    say "Updated to $tag"
    exit 0
  fi

  [ ! -e "$dir" ] || [ -z "$(ls -A "$dir")" ] || die "$dir exists and is not a VPN Gateway install; set VPNGW_DIR"
  ip=$(lan_ip)
  download "$ref" "$dir"
  write_env "$dir" "$ip" "$tag"
  start "$dir"

  say "VPN Gateway $tag is running in $dir"
  echo "    Web UI: http://$ip:8888/  (no authentication: keep it on a trusted LAN)"
  echo "    SOCKS5: $ip:1080"
  echo "    Next: open Connections, Add connection, paste a subscription URL,"
  echo "    then add it to the Default group on Overview, Edit."
}

main "$@"
