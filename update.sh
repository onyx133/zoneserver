#!/usr/bin/env bash
#
# ZoneVPN hard-update.
#
# Stops the collector, force-syncs the code to the latest origin/main (a HARD
# update — local code changes are discarded), reinstalls Python deps if they
# changed, then restarts both services. Your config.json, downloaded xray/GeoIP
# binaries and the state/ folder are git-ignored, so they are preserved and the
# collector simply resumes its cycle loop after the restart.
#
# Triggered by the dashboard "Update server" button (via sudo) or by hand:
#   sudo bash update.sh
#
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVICE_NAME="zonevpn"
DASH_NAME="zonevpn-dashboard"
BRANCH="${ZONEVPN_BRANCH:-main}"

say() { printf "\n\033[1;36m==> %s\033[0m\n" "$*"; }

cd "$APP_DIR"

PREV="$(git rev-parse HEAD)"
ROLLBACK_DIR="$(mktemp -d)"
ROLLBACK_PATCH="$ROLLBACK_DIR/tracked.patch"
git diff --binary --submodule=diff HEAD > "$ROLLBACK_PATCH"
chmod 0600 "$ROLLBACK_PATCH"
if [[ -f "$APP_DIR/config.json" ]]; then
  cp -p "$APP_DIR/config.json" "$ROLLBACK_DIR/config.json"
fi
UNIT_FILES=(
  zonevpn-ahura.service zonevpn-ahura.timer
  zonevpn-kai.service zonevpn-kai.timer
  zonevpn-shah.service zonevpn-shah.timer zonevpn-shah.path
  zonevpn-shah-install.service zonevpn-shah-preflight.service
  zonevpn-shah-preflight.timer zonevpn-shah-egress.service
)
for unit in "${UNIT_FILES[@]}"; do
  if [[ -f "/etc/systemd/system/$unit" ]]; then
    cp -p "/etc/systemd/system/$unit" "$ROLLBACK_DIR/$unit"
  else
    : > "$ROLLBACK_DIR/$unit.absent"
  fi
done
CODE_SWITCHED=false
SERVICE_WAS_ACTIVE="$(systemctl is-active "${SERVICE_NAME}" 2>/dev/null || true)"
KAI_TIMER_WAS_ENABLED="$(systemctl is-enabled zonevpn-kai.timer 2>/dev/null || true)"
AHURA_TIMER_WAS_ENABLED="$(systemctl is-enabled zonevpn-ahura.timer 2>/dev/null || true)"
SHAH_TIMER_WAS_ENABLED="$(systemctl is-enabled zonevpn-shah.timer 2>/dev/null || true)"
SHAH_PATH_WAS_ENABLED="$(systemctl is-enabled zonevpn-shah.path 2>/dev/null || true)"
SHAH_PREFLIGHT_WAS_ENABLED="$(systemctl is-enabled zonevpn-shah-preflight.timer 2>/dev/null || true)"
SHAH_EGRESS_WAS_ENABLED="$(systemctl is-enabled zonevpn-shah-egress.service 2>/dev/null || true)"
SHAH_EGRESS_WAS_ACTIVE="$(systemctl is-active zonevpn-shah-egress.service 2>/dev/null || true)"
restore_on_failure() {
  local status=$?
  trap - EXIT
  if [[ "$status" -ne 0 ]]; then
    set +e
    if [[ "$CODE_SWITCHED" == "true" ]]; then
      git reset --hard "$PREV"
      [[ -s "$ROLLBACK_PATCH" ]] && git apply --whitespace=nowarn "$ROLLBACK_PATCH"
      if [[ -x "$APP_DIR/venv/bin/pip" && -f "$APP_DIR/requirements.txt" ]]; then
        "$APP_DIR/venv/bin/pip" install -r "$APP_DIR/requirements.txt"
      fi
    fi
    [[ -f "$ROLLBACK_DIR/config.json" ]] && cp -p "$ROLLBACK_DIR/config.json" "$APP_DIR/config.json"
    for unit in "${UNIT_FILES[@]}"; do
      if [[ -f "$ROLLBACK_DIR/$unit" ]]; then
        cp -p "$ROLLBACK_DIR/$unit" "/etc/systemd/system/$unit"
      elif [[ -f "$ROLLBACK_DIR/$unit.absent" ]]; then
        rm -f "/etc/systemd/system/$unit"
      fi
    done
    systemctl daemon-reload
    [[ "$SERVICE_WAS_ACTIVE" == "active" ]] && systemctl start "${SERVICE_NAME}" 2>/dev/null || true
    if [[ "$AHURA_TIMER_WAS_ENABLED" == "enabled" ]]; then
      systemctl enable --now zonevpn-ahura.timer 2>/dev/null || true
    else
      systemctl disable --now zonevpn-ahura.timer 2>/dev/null || true
    fi
    if [[ "$KAI_TIMER_WAS_ENABLED" == "enabled" ]]; then
      systemctl enable --now zonevpn-kai.timer 2>/dev/null || true
    else
      systemctl disable --now zonevpn-kai.timer 2>/dev/null || true
    fi
    if [[ "$SHAH_TIMER_WAS_ENABLED" == "enabled" ]]; then
      systemctl enable --now zonevpn-shah.timer 2>/dev/null || true
    else
      systemctl disable --now zonevpn-shah.timer 2>/dev/null || true
    fi
    if [[ "$SHAH_PATH_WAS_ENABLED" == "enabled" ]]; then
      systemctl enable --now zonevpn-shah.path 2>/dev/null || true
    else
      systemctl disable --now zonevpn-shah.path 2>/dev/null || true
    fi
    if [[ "$SHAH_PREFLIGHT_WAS_ENABLED" == "enabled" ]]; then
      systemctl enable --now zonevpn-shah-preflight.timer 2>/dev/null || true
    else
      systemctl disable --now zonevpn-shah-preflight.timer 2>/dev/null || true
    fi
    if [[ "$SHAH_EGRESS_WAS_ENABLED" == "enabled" ]]; then
      systemctl enable zonevpn-shah-egress.service 2>/dev/null || true
    else
      systemctl disable zonevpn-shah-egress.service 2>/dev/null || true
    fi
    if [[ "$SHAH_EGRESS_WAS_ACTIVE" == "active" ]]; then
      systemctl start zonevpn-shah-egress.service 2>/dev/null || true
    else
      systemctl stop zonevpn-shah-egress.service 2>/dev/null || true
    fi
  fi
  rm -rf -- "$ROLLBACK_DIR"
  exit "$status"
}
trap restore_on_failure EXIT

say "Stopping ${SERVICE_NAME} ..."
systemctl stop zonevpn-kai.timer 2>/dev/null || true
systemctl stop zonevpn-ahura.timer 2>/dev/null || true
systemctl stop zonevpn-shah.timer 2>/dev/null || true
systemctl stop zonevpn-shah.path 2>/dev/null || true
systemctl stop zonevpn-shah-install.service 2>/dev/null || true
systemctl stop zonevpn-shah-preflight.timer 2>/dev/null || true
systemctl stop zonevpn-shah-preflight.service 2>/dev/null || true
systemctl stop zonevpn-shah-egress.service 2>/dev/null || true
systemctl stop zonevpn-kai.service 2>/dev/null || true
systemctl stop zonevpn-ahura.service 2>/dev/null || true
systemctl stop zonevpn-shah.service 2>/dev/null || true
systemctl stop "${SERVICE_NAME}" || true

say "Fetching latest code (branch: ${BRANCH}) ..."
git fetch --all --prune
CODE_SWITCHED=true
git reset --hard "origin/${BRANCH}"
NEW="$(git rev-parse HEAD)"
echo "    ${PREV:0:9} -> ${NEW:0:9}"

# Reinstall deps only if requirements.txt changed (cheap no-op otherwise).
if [ -x "$APP_DIR/venv/bin/pip" ]; then
  if ! git diff --quiet "${PREV}" "${NEW}" -- requirements.txt 2>/dev/null; then
    say "requirements.txt changed — reinstalling deps ..."
    "$APP_DIR/venv/bin/pip" install -r "$APP_DIR/requirements.txt"
  else
    echo "    requirements unchanged — skipping pip install."
  fi
fi

# Self-heal the config: pull in any new settings/sections the new code expects,
# preserving the operator's existing values (token, gist id, tuned numbers).
if [ -x "$APP_DIR/venv/bin/python" ] && [ -f "$APP_DIR/config.json" ]; then
  say "Migrating config.json to the latest structure ..."
  "$APP_DIR/venv/bin/python" -m zonevpn.migrate || true
fi

# Refresh the `zonevpn` menu launcher so new menu features land automatically.
if [ -f "$APP_DIR/zonevpn.sh" ]; then
  chmod +x "$APP_DIR/zonevpn.sh"
  ln -sf "$APP_DIR/zonevpn.sh" /usr/local/bin/zonevpn 2>/dev/null || true
fi

if [ -f "$APP_DIR/zonevpn/source_policy.py" ]; then
  say "Applying measured source policy ..."
  "$APP_DIR/venv/bin/python" -m zonevpn.source_policy
fi

if [ -f "$APP_DIR/install-kai-provider.sh" ]; then
  say "Refreshing managed Kai provider units ..."
  bash "$APP_DIR/install-kai-provider.sh"
fi

if [ -f "$APP_DIR/install-shah-provider.sh" ]; then
  say "Refreshing managed Shah provider units ..."
  bash "$APP_DIR/install-shah-provider.sh"
fi

if [ -f "$APP_DIR/install-ahura-provider.sh" ]; then
  say "Refreshing managed Ahura provider units ..."
  bash "$APP_DIR/install-ahura-provider.sh"
fi

say "Restarting services ..."
systemctl daemon-reload || true
systemctl start "${SERVICE_NAME}"
systemctl restart "${DASH_NAME}" 2>/dev/null || true
trap - EXIT
rm -rf -- "$ROLLBACK_DIR"

say "Update complete: ${NEW:0:9}"
