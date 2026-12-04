#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRET_PATH="/etc/zonevpn/kai-provider.json"
SERVICE_TEMPLATE="$APP_DIR/systemd/zonevpn-kai.service.in"
TIMER_TEMPLATE="$APP_DIR/systemd/zonevpn-kai.timer"

if [[ "$EUID" -ne 0 ]]; then
  echo "install-kai-provider.sh must run as root" >&2
  exit 1
fi

RUN_USER="$(systemctl show zonevpn.service -p User --value 2>/dev/null || true)"
RUN_USER="${RUN_USER:-root}"
TMP_UNIT="$(mktemp)"
trap 'rm -f "$TMP_UNIT"' EXIT
sed -e "s|@APP_DIR@|$APP_DIR|g" -e "s|@RUN_USER@|$RUN_USER|g" \
  "$SERVICE_TEMPLATE" > "$TMP_UNIT"
install -m 0644 "$TMP_UNIT" /etc/systemd/system/zonevpn-kai.service
install -m 0644 "$TIMER_TEMPLATE" /etc/systemd/system/zonevpn-kai.timer
systemctl daemon-reload

ROLE="$($APP_DIR/venv/bin/python -c \
  "import json; print(json.load(open('$APP_DIR/config.json')).get('publisher_role', 'unknown'))" \
  2>/dev/null || echo unknown)"

if [[ "$ROLE" == "primary" && -f "$SECRET_PATH" ]]; then
  "$APP_DIR/venv/bin/python" - "$APP_DIR/config.json" <<'PY'
import json, os, sys, tempfile
path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    value = json.load(handle)
items = value.setdefault("api_sources", [])
row = next((item for item in items if item.get("id") == "kaivpn"), None)
settings = {"id": "kaivpn", "name": "KaiVPN", "url": "", "enabled": True,
            "refresh_minutes": 10, "stale_hours": 24}
if row is None:
    if len(items) >= 8:
        raise SystemExit("Cannot add KaiVPN: API source limit reached")
    items.append(settings)
else:
    row.update(settings)
fd, temporary = tempfile.mkstemp(prefix=".config-", dir=os.path.dirname(path) or ".")
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)
finally:
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
PY
  systemctl enable --now zonevpn-kai.timer
else
  systemctl disable --now zonevpn-kai.timer 2>/dev/null || true
fi
