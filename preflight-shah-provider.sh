#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRET_PATH="/etc/zonevpn/shah-provider.json"

if [[ "$EUID" -ne 0 ]]; then
  exit 1
fi

ROLE="$($APP_DIR/venv/bin/python -c \
  "import json; print(json.load(open('$APP_DIR/config.json')).get('publisher_role', 'unknown'))" \
  2>/dev/null || echo unknown)"
if [[ "$ROLE" != "primary" ]]; then
  exit 0
fi

SAFE=false
if [[ -f "$SECRET_PATH" && ! -L "$SECRET_PATH" ]]; then
  OWNER="$(stat -c '%u' "$SECRET_PATH" 2>/dev/null || echo invalid)"
  MODE="$(stat -c '%a' "$SECRET_PATH" 2>/dev/null || echo invalid)"
  if [[ "$OWNER" == "0" && "$MODE" == "600" ]]; then
    SAFE=true
  fi
fi

ENABLED="$(systemctl is-enabled zonevpn-shah.timer 2>/dev/null || true)"
if [[ "$SAFE" == "true" && "$ENABLED" != "enabled" ]]; then
  ZONEVPN_SHAH_SECRET_CHANGED=1 exec /bin/bash "$APP_DIR/install-shah-provider.sh"
fi
if [[ "$SAFE" != "true" && "$ENABLED" == "enabled" ]]; then
  exec /bin/bash "$APP_DIR/install-shah-provider.sh"
fi
