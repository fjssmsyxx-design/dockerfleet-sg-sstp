#!/bin/sh
# Single container: userspace SSTP gateway listening directly on 0.0.0.0:$PORT.
#   GET /health -> 200 ok ; WS_PATH (/sg) -> VLESS+WS inbound ; other paths -> 404
# Outbound traffic goes through the VPN Gate SSTP relay (userspace, no TUN/root).
# The platform terminates TLS in front of $PORT, so no reverse proxy is needed.
# The VLESS UUID comes only from the UUID environment variable.
set -e
APP_DIR="${APP_DIR:-/app}"
export PORT="${PORT:-8080}"

if [ -z "$UUID" ]; then
  echo "error: UUID environment variable is required"
  exit 1
fi

exec python3 "$APP_DIR/gateway.py"
