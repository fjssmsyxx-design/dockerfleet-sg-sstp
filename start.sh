#!/bin/sh
# Starts Mihomo (VLESS+WS inbound -> VPN Gate US residential OpenVPN exits) and Caddy (public HTTP/WS entry on $PORT).
set -e
APP_DIR="${APP_DIR:-/app}"
RUN_DIR="${RUN_DIR:-/tmp/run}"
mkdir -p "$RUN_DIR"

if [ -z "$UUID" ]; then
  echo "error: UUID environment variable is required"
  exit 1
fi
case "$UUID" in
  *[!0-9a-fA-F-]*) echo "error: UUID env var has invalid characters"; exit 1 ;;
esac

sed "s|__UUID__|${UUID}|g" "$APP_DIR/config.yaml.tmpl" > "$RUN_DIR/config.yaml"
chmod 600 "$RUN_DIR/config.yaml"

GOMEMLIMIT=140MiB "$APP_DIR/mihomo" -d "$RUN_DIR" -f "$RUN_DIR/config.yaml" &
MIHOMO_PID=$!

PORT="${PORT:-8080}"
export PORT
trap 'kill $MIHOMO_PID 2>/dev/null' EXIT INT TERM
GOMEMLIMIT=30MiB "$APP_DIR/caddy" run --config "$APP_DIR/Caddyfile" --adapter caddyfile
