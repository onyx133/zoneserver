#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRET_PATH="/etc/zonevpn/ahura-provider.json"
BOOTSTRAP_PATH="/etc/zonevpn/ahura-bootstrap.json"
SERVICE_TEMPLATE="$APP_DIR/systemd/zonevpn-ahura.service.in"
TIMER_TEMPLATE="$APP_DIR/systemd/zonevpn-ahura.timer"

if [[ "$EUID" -ne 0 ]]; then
  echo "install-ahura-provider.sh must run as root" >&2
  exit 1
fi

cd "$APP_DIR"

RUN_USER="$(systemctl show zonevpn.service -p User --value 2>/dev/null || true)"
RUN_USER="${RUN_USER:-root}"
ROLE="$($APP_DIR/venv/bin/python -c \
  "import json; print(json.load(open('$APP_DIR/config.json')).get('publisher_role', 'unknown'))" \
  2>/dev/null || echo unknown)"
FETCH_ROLE="primary"
if [[ -f "$SECRET_PATH" ]]; then
  FETCH_ROLE="$($APP_DIR/venv/bin/python - "$SECRET_PATH" <<'PY'
import sys
from pathlib import Path
from zonevpn.ahura_provider import load_secret
print(load_secret(Path(sys.argv[1]))["fetch_role"])
PY
)"
fi

TMP_UNIT="$(mktemp)"
trap 'rm -f "$TMP_UNIT"' EXIT
sed -e "s|@APP_DIR@|$APP_DIR|g" -e "s|@RUN_USER@|$RUN_USER|g" \
  -e "s|@FETCH_ROLE@|$FETCH_ROLE|g" "$SERVICE_TEMPLATE" > "$TMP_UNIT"
install -m 0644 "$TMP_UNIT" /etc/systemd/system/zonevpn-ahura.service
install -m 0644 "$TIMER_TEMPLATE" /etc/systemd/system/zonevpn-ahura.timer
systemctl daemon-reload

if [[ "$ROLE" == "$FETCH_ROLE" && -f "$SECRET_PATH" ]]; then
  "$APP_DIR/venv/bin/python" - "$APP_DIR/config.json" <<'PY'
import json, os, stat, sys, tempfile
path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    value = json.load(handle)
previous = os.stat(path)
items = value.setdefault("api_sources", [])
row = next((item for item in items if item.get("id") == "ahuravpn"), None)
settings = {"id": "ahuravpn", "name": "AhuraVPN", "url": "", "enabled": True,
            "refresh_minutes": 10, "stale_hours": 24}
if row is None:
    if len(items) >= 8:
        raise SystemExit("Cannot add AhuraVPN: API source limit reached")
    items.append(settings)
else:
    row.update(settings)
fd, temporary = tempfile.mkstemp(prefix=".config-", dir=os.path.dirname(path) or ".")
try:
    os.fchmod(fd, stat.S_IMODE(previous.st_mode))
    if hasattr(os, "fchown"):
        os.fchown(fd, previous.st_uid, previous.st_gid)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
finally:
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
PY
  "$APP_DIR/venv/bin/python" - "$APP_DIR/config.json" "$BOOTSTRAP_PATH" <<'PY'
import json, math, stat, sys, time
from pathlib import Path
from zonevpn import api_sources

config_path, bootstrap_path = map(Path, sys.argv[1:])
configured = json.loads(config_path.read_text(encoding="utf-8"))["api_sources"]
item = next((row for row in api_sources.effective(configured)
             if row["id"] == "ahuravpn"), None)
if item is None or item["url"]:
    raise SystemExit("Ahura source is not configured as managed")
try:
    info = bootstrap_path.stat()
except FileNotFoundError:
    existing = api_sources.read_record(item)
    if len(existing.get("links", [])) < 3:
        raise SystemExit("Ahura bootstrap is required before enabling refresh")
else:
    if (not stat.S_ISREG(info.st_mode) or info.st_size > 8 * 1024 * 1024
            or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077):
        raise SystemExit("Ahura bootstrap must be a root-owned 0600 regular file")
    value = json.loads(bootstrap_path.read_text(encoding="utf-8"))
    if (not isinstance(value, dict)
            or set(value) != {"version", "captured_at", "links"}
            or value.get("version") != 1
            or type(value.get("captured_at")) not in (int, float)
            or not math.isfinite(value["captured_at"])
            or value["captured_at"] > time.time() + 300
            or value["captured_at"] < time.time() - 7 * 86400
            or not isinstance(value.get("links"), list)
            or not 3 <= len(value["links"]) <= 500
            or any(not isinstance(link, str) or len(link) > 65536
                   for link in value["links"])):
        raise SystemExit("Ahura bootstrap format is invalid")
    existing = api_sources.read_record(item)
    if existing.get("last_success", 0) < value["captured_at"]:
        api_sources.finish_managed_refresh(
            item, value["links"], value["captured_at"], 0,
            provider="ahura")
PY
  systemctl enable --now zonevpn-ahura.timer
else
  systemctl disable --now zonevpn-ahura.timer 2>/dev/null || true
fi
