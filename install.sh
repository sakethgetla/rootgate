#!/bin/bash
# Install or update rootgate. Run as root:  sudo ./install.sh
# Uninstall:                                sudo ./install.sh --uninstall [--purge]
#
# Copies the code into /opt/rootgate (owned by root, so the agent cannot edit
# what is live), creates the `rootgate` user, writes /etc/rootgate/config.json
# on first install, and (re)starts both services.
# Restarting the broker cancels pending requests and closes any open root window.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "install.sh: run as root (sudo ./install.sh)" >&2; exit 1; }
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST=/opt/rootgate
UNITS="rootgate-broker.service rootgate-web.service"

if [ "${1:-}" = "--uninstall" ]; then
  systemctl disable --now rootgate-web.service rootgate-broker.service 2>/dev/null || true
  systemctl stop rootgate-revoke.timer 2>/dev/null || true
  rm -f /etc/sudoers.d/95-rootgate-agent /etc/sudoers.d/.rootgate.tmp
  for u in $UNITS; do rm -f "/etc/systemd/system/$u"; done
  systemctl daemon-reload
  rm -f /usr/local/bin/request-root /usr/local/bin/rootgate
  rm -rf "$DEST"
  if [ "${2:-}" = "--purge" ]; then
    rm -rf /etc/rootgate /var/lib/rootgate /var/log/rootgate.log
    userdel rootgate 2>/dev/null || true
    echo "rootgate removed, including keys, config and log."
  else
    echo "rootgate removed. Kept /etc/rootgate, /var/lib/rootgate (keys) and /var/log/rootgate.log; add --purge to delete them."
  fi
  exit 0
fi

command -v node >/dev/null || { echo "node not found" >&2; exit 1; }
[ "$(command -v node)" = /usr/bin/node ] || echo "warning: units use /usr/bin/node, but node is at $(command -v node)"

# 1. Service user for the web server.
if ! id rootgate >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin rootgate
  echo "created user rootgate"
fi

# 2. Code. -L copies file contents rather than symlinks, so nothing live can
#    point back into the agent-writable repo.
NEW="$(mktemp -d /opt/.rootgate-new.XXXXXX)"
cp -RL "$SRC/bin" "$SRC/lib" "$SRC/public" "$NEW/"
chown -R root:root "$NEW"
chmod -R u=rwX,go=rX "$NEW"
chmod 755 "$NEW" "$NEW"/bin/*
rm -rf "$DEST.old"
[ -d "$DEST" ] && mv "$DEST" "$DEST.old"
mv "$NEW" "$DEST"
rm -rf "$DEST.old"
ln -sf "$DEST/bin/request-root" /usr/local/bin/request-root
ln -sf "$DEST/bin/rootgate" /usr/local/bin/rootgate

# 3. Config (first install only). The ntfy topic is the only secret in it.
install -d -m 700 -o root -g root /etc/rootgate
if [ ! -f /etc/rootgate/config.json ]; then
  TOPIC="rootgate-$(head -c 18 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  umask 077
  cat > /etc/rootgate/config.json <<EOF
{
  "ntfyTopic": "$TOPIC",
  "ntfyServer": "https://ntfy.sh",
  "publicUrl": "https://approve.sakethgetla.com/",
  "grantUser": "agent",
  "maxMinutes": 30
}
EOF
  echo "wrote /etc/rootgate/config.json"
fi
chmod 600 /etc/rootgate/config.json
touch /var/log/rootgate.log
chmod 600 /var/log/rootgate.log

# 4. Services. Only reload systemd when a unit file changed: daemon-reload
#    restarts the count of "N minutes from now" transient timers, which can
#    silently extend other temporary sudo windows on this machine.
RELOAD=0
for u in $UNITS; do
  if ! cmp -s "$SRC/systemd/$u" "/etc/systemd/system/$u"; then
    install -m 644 "$SRC/systemd/$u" "/etc/systemd/system/$u"
    RELOAD=1
  fi
done
[ "$RELOAD" = 1 ] && systemctl daemon-reload
# `systemctl enable` also reloads systemd, so only run it when needed.
for u in $UNITS; do systemctl is-enabled -q "$u" 2>/dev/null || systemctl enable "$u" >/dev/null; done
systemctl restart rootgate-broker.service
systemctl restart rootgate-web.service
sleep 1
systemctl --no-pager --lines=0 status rootgate-broker.service rootgate-web.service || true

echo
echo "Installed. ntfy topic (subscribe to it in the ntfy app on the phone):"
python3 -c 'import json;print("  "+json.load(open("/etc/rootgate/config.json"))["ntfyTopic"])' 2>/dev/null \
  || grep -o '"ntfyTopic": *"[^"]*"' /etc/rootgate/config.json
