#!/usr/bin/env bash
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRET_PATH="/etc/zonevpn/shah-provider.json"
EGRESS_MARKER="/etc/zonevpn/shah-egress-enabled"
SERVICE_TEMPLATE="$APP_DIR/systemd/zonevpn-shah.service.in"
TIMER_TEMPLATE="$APP_DIR/systemd/zonevpn-shah.timer"
PATH_TEMPLATE="$APP_DIR/systemd/zonevpn-shah.path"
INSTALL_SERVICE_TEMPLATE="$APP_DIR/systemd/zonevpn-shah-install.service.in"
PREFLIGHT_SERVICE_TEMPLATE="$APP_DIR/systemd/zonevpn-shah-preflight.service.in"
PREFLIGHT_TIMER_TEMPLATE="$APP_DIR/systemd/zonevpn-shah-preflight.timer"
EGRESS_TEMPLATE="$APP_DIR/systemd/zonevpn-shah-egress.service.in"

if [[ "$EUID" -ne 0 ]]; then
  echo "install-shah-provider.sh must run as root" >&2
  exit 1
fi
RUN_USER="$(systemctl show zonevpn.service -p User --value 2>/dev/null || true)"
RUN_USER="${RUN_USER:-root}"
cd "$APP_DIR"
run_as_collector() {
  if [[ "$RUN_USER" == "root" ]]; then
    "$@"
  else
    runuser -u "$RUN_USER" -- "$@"
  fi
}
TMP_UNIT="$(mktemp)"
TMP_INSTALL_UNIT="$(mktemp)"
TMP_PREFLIGHT_UNIT="$(mktemp)"
trap 'rm -f "$TMP_UNIT" "$TMP_INSTALL_UNIT" "$TMP_PREFLIGHT_UNIT"' EXIT
sed -e "s|@APP_DIR@|$APP_DIR|g" -e "s|@RUN_USER@|$RUN_USER|g" \
  "$SERVICE_TEMPLATE" > "$TMP_UNIT"
sed -e "s|@APP_DIR@|$APP_DIR|g" \
  "$INSTALL_SERVICE_TEMPLATE" > "$TMP_INSTALL_UNIT"
sed -e "s|@APP_DIR@|$APP_DIR|g" \
  "$PREFLIGHT_SERVICE_TEMPLATE" > "$TMP_PREFLIGHT_UNIT"
install -m 0644 "$TMP_UNIT" /etc/systemd/system/zonevpn-shah.service
install -m 0644 "$TIMER_TEMPLATE" /etc/systemd/system/zonevpn-shah.timer
install -m 0644 "$PATH_TEMPLATE" /etc/systemd/system/zonevpn-shah.path
install -m 0644 "$TMP_INSTALL_UNIT" /etc/systemd/system/zonevpn-shah-install.service
install -m 0644 "$TMP_PREFLIGHT_UNIT" /etc/systemd/system/zonevpn-shah-preflight.service
install -m 0644 "$PREFLIGHT_TIMER_TEMPLATE" /etc/systemd/system/zonevpn-shah-preflight.timer
install -m 0644 "$EGRESS_TEMPLATE" /etc/systemd/system/zonevpn-shah-egress.service
systemctl daemon-reload

ROLE="$($APP_DIR/venv/bin/python -c \
  "import json; print(json.load(open('$APP_DIR/config.json')).get('publisher_role', 'unknown'))" \
  2>/dev/null || echo unknown)"

if [[ "$ROLE" == "primary" ]]; then
  "$APP_DIR/venv/bin/python" - "$APP_DIR/config.json" <<'PY'
import json, os, stat, sys, tempfile
from zonevpn import api_sources
path = sys.argv[1]
original = os.stat(path, follow_symlinks=False)
if not stat.S_ISREG(original.st_mode):
    raise SystemExit("ZoneVPN config must be a regular file")
with open(path, encoding="utf-8") as handle:
    value = json.load(handle)
items = value.setdefault("api_sources", [])
row = next((item for item in items if item.get("id") == "shahvpn"), None)
settings = {"id": "shahvpn", "name": "ShahVPN", "url": "", "enabled": True,
            "refresh_minutes": 10, "stale_hours": 24}
if row is None:
    effective = api_sources.effective(items)
    inherited = next((item for item in effective if item.get("id") == "shahvpn"), None)
    if inherited is not None and inherited != settings:
        raise SystemExit("The shahvpn source id is already used by dashboard settings")
    if inherited is None and len(effective) >= 8:
        raise SystemExit("Cannot add ShahVPN: API source limit reached")
    if inherited is None:
        items.append(settings)
else:
    row.update(settings)
fd, temporary = tempfile.mkstemp(prefix=".config-", dir=os.path.dirname(path) or ".")
try:
    os.fchown(fd, original.st_uid, original.st_gid)
    os.fchmod(fd, stat.S_IMODE(original.st_mode))
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    directory = os.open(os.path.dirname(path) or ".", os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
finally:
    try:
        os.unlink(temporary)
    except FileNotFoundError:
        pass
PY
fi

SECRET_OK=false
if [[ "$ROLE" == "primary" && -f "$SECRET_PATH" && ! -L "$SECRET_PATH" ]]; then
  SECRET_OWNER="$(stat -c '%u' "$SECRET_PATH" 2>/dev/null || echo invalid)"
  SECRET_MODE="$(stat -c '%a' "$SECRET_PATH" 2>/dev/null || echo invalid)"
  if [[ "$SECRET_OWNER" == "0" && "$SECRET_MODE" == "600" ]]; then
    SECRET_OK=true
  fi
fi

PROXY_REQUIRED=false
if [[ "$SECRET_OK" == "true" ]]; then
  PROXY_REQUIRED="$($APP_DIR/venv/bin/python - "$SECRET_PATH" <<'PY'
import json, sys
try:
    value = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    value = {}
print("true" if value.get("proxy_url") == "socks5://127.0.0.1:19090" else "false")
PY
)"
fi

EGRESS_OK=true
if [[ "$PROXY_REQUIRED" == "true" ]]; then
  EGRESS_OK=false
  KEY_PATH=/etc/zonevpn/shah-egress-key
  HOSTS_PATH=/etc/zonevpn/shah-egress-known_hosts
  if [[ -f "$KEY_PATH" && ! -L "$KEY_PATH" && -f "$HOSTS_PATH" && ! -L "$HOSTS_PATH" \
        && "$(stat -c '%u:%a' "$KEY_PATH" 2>/dev/null || true)" == "0:600" \
        && "$(stat -c '%u:%a' "$HOSTS_PATH" 2>/dev/null || true)" == "0:644" ]]; then
    EGRESS_OK=true
  fi
fi

if [[ "$ROLE" == "primary" && "$SECRET_OK" == "true" && "$EGRESS_OK" == "true" ]]; then
  if [[ "$PROXY_REQUIRED" == "true" ]]; then
    install -o root -g root -m 0600 /dev/null "$EGRESS_MARKER"
    systemctl enable zonevpn-shah-egress.service
    systemctl restart zonevpn-shah-egress.service
  else
    rm -f "$EGRESS_MARKER"
    systemctl disable --now zonevpn-shah-egress.service 2>/dev/null || true
  fi
  systemctl enable --now zonevpn-shah-preflight.timer
  systemctl enable zonevpn-shah.path
  systemctl restart zonevpn-shah.path
  if [[ "${ZONEVPN_SHAH_SECRET_CHANGED:-0}" == "1" ]]; then
    run_as_collector "$APP_DIR/venv/bin/python" - <<'PY'
from zonevpn import api_sources, config
cfg = config.load()
item = next((row for row in api_sources.effective(cfg.get("api_sources", []))
             if row["id"] == "shahvpn"), None)
if item is not None:
    record = api_sources.read_record(item)
    if record.get("managed_provider") == "shah":
        record["next_check_at"] = 0
        record["status"] = "waiting"
        record["message"] = "Provider credential changed; fresh check scheduled"
        api_sources._save(item, record)
PY
  fi
  systemctl enable zonevpn-shah.timer
  systemctl restart zonevpn-shah.timer
else
  systemctl disable --now zonevpn-shah.timer 2>/dev/null || true
  rm -f "$EGRESS_MARKER"
  systemctl disable --now zonevpn-shah-egress.service 2>/dev/null || true
  if [[ "$ROLE" == "primary" ]]; then
    systemctl enable --now zonevpn-shah-preflight.timer
    systemctl enable zonevpn-shah.path
    systemctl restart zonevpn-shah.path
    run_as_collector "$APP_DIR/venv/bin/python" - <<'PY'
import time
from zonevpn import api_sources, config
cfg = config.load()
item = next((row for row in api_sources.effective(cfg.get("api_sources", []))
             if row["id"] == "shahvpn"), None)
if item is not None:
    now = time.time()
    api_sources.fail_managed_refresh(
        item, now, 0, "error",
        "Shah provider secret or restricted egress is missing or unsafe; watching for changes",
        provider="shah")
PY
  else
    systemctl disable --now zonevpn-shah.path 2>/dev/null || true
    systemctl disable --now zonevpn-shah-preflight.timer 2>/dev/null || true
  fi
fi
