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
if [[ "$ROLE" != "primary" && "$ROLE" != "backup" ]]; then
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

if [[ "$SAFE" == "true" ]]; then
  read -r PROXY_REQUIRED SECRET_FETCH_ROLE < <($APP_DIR/venv/bin/python - "$SECRET_PATH" <<'PY'
import json, sys
try:
    value = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    value = {}
proxy = "true" if value.get("proxy_url") == "socks5://127.0.0.1:19090" else "false"
role = value.get("fetch_role", "primary")
print(proxy, role if role in {"primary", "backup"} else "invalid")
PY
)
  if [[ "$SECRET_FETCH_ROLE" != "$ROLE" ]]; then
    SAFE=false
  fi
  if [[ "$PROXY_REQUIRED" == "true" ]]; then
    KEY_PATH=/etc/zonevpn/shah-egress-key
    HOSTS_PATH=/etc/zonevpn/shah-egress-known_hosts
    if [[ ! -f "$KEY_PATH" || -L "$KEY_PATH" || ! -f "$HOSTS_PATH" || -L "$HOSTS_PATH" \
          || "$(stat -c '%u:%a' "$KEY_PATH" 2>/dev/null || true)" != "0:600" \
          || "$(stat -c '%u:%a' "$HOSTS_PATH" 2>/dev/null || true)" != "0:644" ]]; then
      SAFE=false
    fi
  fi
fi

ENABLED="$(systemctl is-enabled zonevpn-shah.timer 2>/dev/null || true)"
if [[ "$SAFE" == "true" && "$ENABLED" != "enabled" ]]; then
  ZONEVPN_SHAH_SECRET_CHANGED=1 exec /bin/bash "$APP_DIR/install-shah-provider.sh"
fi
if [[ "$SAFE" != "true" && "$ENABLED" == "enabled" ]]; then
  exec /bin/bash "$APP_DIR/install-shah-provider.sh"
fi
