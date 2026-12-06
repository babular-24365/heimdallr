#!/usr/bin/env bash
# Install (or remove) the Heimdallr bridge on a Ragnar Pi.
#   sudo ./install.sh              install or update, then start
#   sudo ./install.sh uninstall    stop and remove (keeps config and logs)
set -euo pipefail

PREFIX=/opt/heimdallr
CONF=/etc/ragnar/heimdallr.json
UNIT=/etc/systemd/system/heimdallr-bridge.service
UPD=/etc/systemd/system/heimdallr-update
ESPTOOL_VER=5.7.0           # keep in step with ESPTOOL_VERSION in heimdallr_bridge/updates.py
ET="$PREFIX/esptool"
HERE="$(cd "$(dirname "$0")" && pwd)"

die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "run with sudo"

has_unit() { systemctl list-unit-files "$1" --no-legend 2>/dev/null | grep -q "^$1"; }

if [ "${1:-install}" = "uninstall" ]; then
    systemctl disable --now heimdallr-bridge heimdallr-update.path 2>/dev/null || true
    rm -f "$UNIT" "$UPD.service" "$UPD.path" "$PREFIX/source"
    rm -rf "$UNIT.d" "$PREFIX/bridge" "$ET"
    systemctl daemon-reload
    echo "Removed. Kept $CONF, /var/lib/heimdallr and /var/log/ragnar/heimdallr.jsonl."
    exit 0
fi

python3 -c 'import sys; sys.exit(sys.version_info < (3, 7))' || die "needs Python 3.7 or newer"
[ -d "$HERE/heimdallr_bridge" ] || die "run this from the bridge folder"

echo "Installing the bridge to $PREFIX/bridge"
install -d "$PREFIX/bridge"
rm -rf "$PREFIX/bridge/heimdallr_bridge"
cp -r "$HERE/heimdallr_bridge" "$PREFIX/bridge/"
find "$PREFIX/bridge" -name __pycache__ -type d -prune -exec rm -rf {} +
install -m 644 "$HERE/heimdallr.example.json" "$PREFIX/bridge/heimdallr.example.json"

# Config: create a minimal one on first install; never overwrite an existing one.
install -d /etc/ragnar
if [ ! -f "$CONF" ]; then
    ragnar_dir=/home/ragnar/Ragnar
    if has_unit ragnar.service; then
        wd="$(systemctl show -p WorkingDirectory --value ragnar.service 2>/dev/null || true)"
        [ -n "$wd" ] && [ -d "$wd/data" ] && ragnar_dir="$wd"
    fi
    printf '{\n  "ragnar_dir": "%s",\n  "alerts": {"profile": "alert"}\n}\n' "$ragnar_dir" > "$CONF"
    chmod 644 "$CONF"
    echo "Created $CONF (Ragnar at $ragnar_dir)"
else
    echo "Keeping existing $CONF"
fi

# Start with Ragnar when it's installed as ragnar.service, else at boot.
if has_unit ragnar.service; then
    install -m 644 "$HERE/systemd/heimdallr-bridge.service" "$UNIT"
else
    echo "ragnar.service not found: the bridge will start at boot instead of with Ragnar"
    sed -e 's/^After=ragnar.service/After=multi-user.target/' -e '/^PartOf=ragnar.service/d' \
        -e 's/^WantedBy=ragnar.service/WantedBy=multi-user.target/' \
        "$HERE/systemd/heimdallr-bridge.service" > "$UNIT"
    chmod 644 "$UNIT"
fi

# The unit makes the whole filesystem read-only. Reading Ragnar's databases still
# needs one exception: SQLite has to create a small shared-memory file (-shm) next
# to a WAL database when Ragnar hasn't left one open. The database itself is
# opened read-only and never changed. The path comes from the config.
ragnar_dir="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("ragnar_dir") or "/home/ragnar/Ragnar")' "$CONF")" \
    || die "could not read $CONF"
install -d "$UNIT.d"
printf '[Service]\n# Written by install.sh from ragnar_dir in %s\nReadWritePaths=-%s/data/networks\n' \
    "$CONF" "$ragnar_dir" > "$UNIT.d/ragnar-data.conf"
chmod 644 "$UNIT.d/ragnar-data.conf"
echo "Allowing SQLite's shared-memory files under $ragnar_dir/data/networks"

(cd "$PREFIX/bridge" && python3 -m heimdallr_bridge --self-test) || die "self-test failed"

# One-click updates from Ragnar's Settings tab: remember the checkout this was
# installed from (the updater runs git pull there), and install the units that
# run an update when the tab asks for one.
src="$(cd "$HERE/.." && pwd)"
if [ -d "$src/.git" ]; then
    echo "$src" > "$PREFIX/source"
    echo "One-click updates will pull $src"
else
    rm -f "$PREFIX/source"
    echo "$src isn't a git checkout: updates from the tab are off; update by hand"
fi
# Firmware updates from the tab: esptool (Espressif's flashing tool), pinned, in
# its own virtual environment so the system's Python isn't touched. It needs
# internet once, and Python 3.10 or newer; if it can't be installed, everything
# else still works and the tab says firmware is flashed with the web flasher.
if [ "$(cat "$ET/VERSION" 2>/dev/null)" = "$ESPTOOL_VER" ] && [ -x "$ET/bin/esptool" ]; then
    echo "esptool $ESPTOOL_VER is installed (firmware updates from the tab)"
elif ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; then
    echo "warning: esptool $ESPTOOL_VER needs Python 3.10 or newer: firmware updates from the tab are off" >&2
else
    echo "Installing esptool $ESPTOOL_VER to $ET for firmware updates from the tab (needs internet)"
    rm -rf "$ET"
    if python3 -m venv "$ET" && "$ET/bin/pip" install -q --disable-pip-version-check "esptool==$ESPTOOL_VER"             && "$ET/bin/esptool" version >/dev/null; then
        echo "$ESPTOOL_VER" > "$ET/VERSION"
    else
        rm -rf "$ET"
        echo "warning: couldn't install esptool (offline, or python3-venv missing: sudo apt install python3-venv)." >&2
        echo "warning: firmware updates from the tab are off; everything else works. Run install.sh again to retry." >&2
    fi
fi

install -m 644 "$HERE/systemd/heimdallr-update.service" "$UPD.service"
install -m 644 "$HERE/systemd/heimdallr-update.path" "$UPD.path"

systemctl daemon-reload
systemctl enable heimdallr-bridge >/dev/null
systemctl enable --now heimdallr-update.path >/dev/null
systemctl restart heimdallr-bridge
sleep 2
systemctl --no-pager --lines=5 status heimdallr-bridge || true
echo
echo "Installed. Follow it with: journalctl -u heimdallr-bridge -f"
echo "Status: cat /var/lib/heimdallr/status.json"
