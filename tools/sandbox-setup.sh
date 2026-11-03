#!/usr/bin/env bash
#
# Rebuilds from scratch the analysis sandbox for the official ZED! client.
#
# The client is a Linux/amd64 binary: on Apple Silicon macOS it runs under
# emulation, inside a container. None of this must run on the host.
#
# Usage:
#   tools/sandbox-setup.sh
#
# Package expected in sandbox/ (not versioned):
#   ZEDFREE-2025.1.14.Ubuntu22.04.amd64.deb
#
set -euo pipefail

# Container engine. podman where it is native (Fedora Atomic, secureblue),
# docker elsewhere.
#
# ENGINE may hold **several words**, which is what makes this usable from
# inside a distrobox: the sandbox container belongs on the host's podman, not
# on a nested one, and distrobox reaches the host with a prefix.
#
#   ENGINE="distrobox-host-exec podman"   from inside a distrobox
#   ENGINE=podman                          on the host
#
if [ -z "${ENGINE:-}" ]; then
  if [ -f /run/.containerenv ] || [ -f /.dockerenv ]; then
    # Inside a container ourselves: prefer the host's engine over a nested one.
    if command -v distrobox-host-exec >/dev/null 2>&1; then
      ENGINE="distrobox-host-exec podman"
    elif command -v host-spawn >/dev/null 2>&1; then
      ENGINE="host-spawn podman"
    fi
  fi
fi
if [ -z "${ENGINE:-}" ]; then
  if command -v docker >/dev/null 2>&1; then ENGINE=docker
  elif command -v podman >/dev/null 2>&1; then ENGINE=podman
  else
    echo "no container engine found (docker or podman). From inside a" >&2
    echo "distrobox, set ENGINE=\"distrobox-host-exec podman\"." >&2
    exit 1
  fi
fi
# Split into an array so a multi-word ENGINE works.
read -r -a ENGINE_CMD <<< "$ENGINE"

CONTAINER=zedrecon
DEB=ZEDFREE-2025.1.14.Ubuntu22.04.amd64.deb
BIN=zed_free

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEB_PATH="$ROOT/sandbox/$DEB"
[ -f "$DEB_PATH" ] || { echo "package missing: $DEB_PATH" >&2; exit 1; }

echo "== container $CONTAINER"
"${ENGINE_CMD[@]}" rm -f "$CONTAINER" >/dev/null 2>&1 || true
"${ENGINE_CMD[@]}" run -d --name "$CONTAINER" --platform linux/amd64 \
    ubuntu:22.04 sleep infinity >/dev/null

echo "== tooling"
"${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c '
  export DEBIAN_FRONTEND=noninteractive
  apt-get -qq update >/dev/null
  apt-get -qq install -y --no-install-recommends \
    libqt5core5a libqt5gui5 libqt5network5 libqt5widgets5 libqt5xml5 \
    libldap-2.5-0 libxslt1.1 \
    xvfb openbox xcompmgr x11-utils x11-apps xdotool imagemagick \
    at-spi2-core python3-pyatspi dbus-x11 >/dev/null'

echo "== installing the client"
"${ENGINE_CMD[@]}" cp "$DEB_PATH" "$CONTAINER:/root/zed.deb" >/dev/null
# Really install: started from a merely extracted tree, the binary looks for
# its resources by absolute path, does not find them, and silently exits with
# code 0. A very misleading symptom.
"${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c '
  export DEBIAN_FRONTEND=noninteractive
  mkdir -p /etc/primx/accessfiles /var/log/zed /work/{in,out,try,witness}
  chmod 1777 /etc/primx/accessfiles /var/log/zed
  touch /etc/primx/users.registry; chmod 666 /etc/primx/users.registry
  dpkg -i /root/zed.deb 2>&1 | grep -vE "update-desktop-database|^Selecting|^Preparing|^Unpacking" || true'

echo "== AT-SPI driver"
"${ENGINE_CMD[@]}" cp "$ROOT/tools/zed_drive.py" "$CONTAINER:/usr/local/bin/zed_drive.py" >/dev/null
"${ENGINE_CMD[@]}" exec "$CONTAINER" chmod +x /usr/local/bin/zed_drive.py

echo "== graphical stack"
"${ENGINE_CMD[@]}" cp "$ROOT/tools/sandbox-xstart.sh" "$CONTAINER:/usr/local/bin/xstart" >/dev/null
"${ENGINE_CMD[@]}" exec "$CONTAINER" chmod +x /usr/local/bin/xstart
"${ENGINE_CMD[@]}" exec -d "$CONTAINER" /usr/local/bin/xstart
sleep 12

echo "== network confinement"
# The client must not reach any service: everything it does stays local.
for net in $("${ENGINE_CMD[@]}" inspect "$CONTAINER" \
        --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}'); do
  "${ENGINE_CMD[@]}" network disconnect "$net" "$CONTAINER" 2>/dev/null \
    && echo "   removed from network $net"
done

echo
"${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c '
  export DISPLAY=:99
  xdpyinfo >/dev/null 2>&1 && echo "   X      : ok" || echo "   X      : FAILED"
  [ -s /tmp/dbus.addr ] && echo "   dbus   : $(cat /tmp/dbus.addr)" || echo "   dbus   : FAILED"
  getent hosts example.com >/dev/null 2>&1 \
    && echo "   network: STILL ACTIVE (abnormal)" || echo "   network: cut"'
echo "   client : /usr/bin/$BIN"
echo
echo "Ready. Start the client:"
echo "  $ENGINE exec -d $CONTAINER bash -c 'export DISPLAY=:99 \\"
echo "      QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 \\"
echo "      DBUS_SESSION_BUS_ADDRESS=\$(cat /tmp/dbus.addr); exec /usr/bin/$BIN'"
