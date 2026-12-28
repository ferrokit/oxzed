#!/usr/bin/env bash
#
# Rebuilds from scratch the analysis sandbox for the official ZED! client.
#
# The client is a Linux/amd64 binary: on Apple Silicon macOS it runs under
# emulation, inside a container. None of this must run on the host.
#
# Usage:
#   tools/sandbox-setup.sh
#   PKG=sandbox/ZEDFREE-2025.1.14.Ubuntu22.04.amd64.deb tools/sandbox-setup.sh
#
# Package expected in sandbox/ (not versioned), either flavour the publisher
# distributes:
#   ZEDFREE-<version>.Ubuntu22.04.amd64.deb     -> ubuntu:22.04 container
#   ZEDFREE-<version>.RockyLinux9.amd64.rpm     -> rockylinux:9 container
#
# The container's distribution follows the package: each is installed by its
# own package manager, on the system it was built for. With several packages
# in sandbox/, PKG chooses; otherwise the script refuses to guess, because the
# client version is what every observation is attached to.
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
  # docker only if its daemon answers: the binary alone is often a leftover
  # or a shim on hosts where podman is the engine actually running.
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    ENGINE=docker
  elif command -v podman >/dev/null 2>&1; then ENGINE=podman
  elif command -v docker >/dev/null 2>&1; then ENGINE=docker
  else
    echo "no container engine found (docker or podman). From inside a" >&2
    echo "distrobox, set ENGINE=\"distrobox-host-exec podman\"." >&2
    exit 1
  fi
fi
# Split into an array so a multi-word ENGINE works.
read -r -a ENGINE_CMD <<< "$ENGINE"

CONTAINER=${CONTAINER:-zedrecon}
BIN=zed_free

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# Which package: PKG if given, else the only one in sandbox/.
if [ -n "${PKG:-}" ]; then
  PKG_PATH=$PKG
  [ -f "$PKG_PATH" ] || PKG_PATH="$ROOT/sandbox/$PKG"
  [ -f "$PKG_PATH" ] || { echo "package missing: $PKG" >&2; exit 1; }
else
  shopt -s nullglob
  found=("$ROOT"/sandbox/ZEDFREE-*.deb "$ROOT"/sandbox/ZEDFREE-*.rpm)
  shopt -u nullglob
  case ${#found[@]} in
    0) echo "no ZEDFREE-*.deb or ZEDFREE-*.rpm package in $ROOT/sandbox/" >&2
       exit 1 ;;
    1) PKG_PATH=${found[0]} ;;
    *) echo "several packages in sandbox/; choose one with PKG=<file>:" >&2
       printf '  %s\n' "${found[@]##*/}" >&2
       exit 1 ;;
  esac
fi

case $PKG_PATH in
  *.deb) FLAVOUR=deb; IMAGE=docker.io/library/ubuntu:22.04 ;;
  *.rpm) FLAVOUR=rpm; IMAGE=docker.io/rockylinux/rockylinux:9 ;;
  *) echo "unknown package type: $PKG_PATH (expected .deb or .rpm)" >&2; exit 1 ;;
esac
echo "== package ${PKG_PATH##*/} ($IMAGE)"

echo "== container $CONTAINER"
"${ENGINE_CMD[@]}" rm -f "$CONTAINER" >/dev/null 2>&1 || true
"${ENGINE_CMD[@]}" run -d --name "$CONTAINER" --platform linux/amd64 \
    "$IMAGE" sleep infinity >/dev/null

echo "== tooling"
# Qt for the client; Xvfb + openbox + xcompmgr for display; AT-SPI to read
# dialogs; xdotool for the hand-drawn toolbar.
#
# Everything is installed **here**, while the container still has network, and
# never afterwards: the last step of this script cuts the container off, and
# reconnecting it later to install a package would undo the confinement this
# sandbox exists for.
if [ "$FLAVOUR" = deb ]; then
  "${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get -qq update >/dev/null
    apt-get -qq install -y --no-install-recommends \
      libqt5core5a libqt5gui5 libqt5network5 libqt5widgets5 libqt5xml5 \
      libldap-2.5-0 libxslt1.1 \
      xvfb openbox xcompmgr x11-utils x11-apps xdotool imagemagick \
      at-spi2-core python3-pyatspi dbus-x11 >/dev/null'
else
  # Same stack under its Enterprise Linux names. openbox, xdotool and
  # ImageMagick come from EPEL, which needs CRB for some dependencies. The
  # client's own libraries (Qt, OpenLDAP, libxslt) are not listed: dnf resolves
  # them from the package when it installs it below.
  #
  # xcompmgr is installed on its own and allowed to fail: it only matters for
  # translucent windows, and sandbox-xstart.sh already tolerates its absence.
  "${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c '
    set -e
    dnf -q -y install dnf-plugins-core epel-release >/dev/null
    dnf -q config-manager --set-enabled crb
    dnf -q -y install --setopt=install_weak_deps=False \
      xorg-x11-server-Xvfb openbox xdpyinfo xdotool ImageMagick \
      at-spi2-core python3-pyatspi dbus-daemon dbus-x11 \
      procps-ng python3 >/dev/null
    dnf -q -y install xcompmgr >/dev/null 2>&1 \
      || echo "   xcompmgr unavailable: translucent windows may render black"'
fi

echo "== installing the client"
# Really install: started from a merely extracted tree, the binary looks for
# its resources by absolute path, does not find them, and silently exits with
# code 0. A very misleading symptom.
if [ "$FLAVOUR" = deb ]; then
  "${ENGINE_CMD[@]}" cp "$PKG_PATH" "$CONTAINER:/root/zed.deb" >/dev/null
  "${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c '
    export DEBIAN_FRONTEND=noninteractive
    mkdir -p /etc/primx/accessfiles /var/log/zed
    chmod 1777 /etc/primx/accessfiles /var/log/zed
    touch /etc/primx/users.registry; chmod 666 /etc/primx/users.registry
    dpkg -i /root/zed.deb 2>&1 | grep -vE "update-desktop-database|^Selecting|^Preparing|^Unpacking" || true'
else
  "${ENGINE_CMD[@]}" cp "$PKG_PATH" "$CONTAINER:/root/zed.rpm" >/dev/null
  # The package is unsigned, hence --nogpgcheck. Its post-install scriptlet
  # creates /etc/primx and the log directory itself.
  "${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c '
    dnf -q -y install --nogpgcheck --setopt=install_weak_deps=False /root/zed.rpm >/dev/null'
fi
"${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c '
  mkdir -p /work/{in,out,try,witness,oracle}
  [ -x /usr/bin/'"$BIN"' ] || { echo "   client binary missing after install" >&2; exit 1; }'

echo "== AT-SPI driver"
"${ENGINE_CMD[@]}" cp "$ROOT/tools/zed_drive.py" "$CONTAINER:/usr/local/bin/zed_drive.py" >/dev/null
"${ENGINE_CMD[@]}" exec "$CONTAINER" chmod +x /usr/local/bin/zed_drive.py

echo "== network confinement"
# The client must not reach any service: everything it does stays local.
#
# The container is rebuilt from its own snapshot with **no network at all**,
# rather than disconnected: disconnecting only works for named networks, and a
# rootless podman container has none to leave (its default is pasta or
# slirp4netns), so the old `network disconnect` loop silently left it online.
# `--network none` means the same thing to docker and to podman, rootless or
# not, and it holds from the first process the new container runs.
IMAGE_SNAPSHOT=localhost/$CONTAINER-snapshot
"${ENGINE_CMD[@]}" commit "$CONTAINER" "$IMAGE_SNAPSHOT" >/dev/null
"${ENGINE_CMD[@]}" rm -f "$CONTAINER" >/dev/null
"${ENGINE_CMD[@]}" run -d --name "$CONTAINER" --platform linux/amd64 \
    --network none "$IMAGE_SNAPSHOT" sleep infinity >/dev/null

echo "== graphical stack"
"${ENGINE_CMD[@]}" cp "$ROOT/tools/sandbox-xstart.sh" "$CONTAINER:/usr/local/bin/xstart" >/dev/null
"${ENGINE_CMD[@]}" exec "$CONTAINER" chmod +x /usr/local/bin/xstart
"${ENGINE_CMD[@]}" exec -d "$CONTAINER" /usr/local/bin/xstart
sleep 12

echo
"${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c '
  export DISPLAY=:99
  xdpyinfo >/dev/null 2>&1 && echo "   X      : ok" || echo "   X      : FAILED"
  [ -s /tmp/dbus.addr ] && echo "   dbus   : $(cat /tmp/dbus.addr)" || echo "   dbus   : FAILED"
  if getent hosts example.com >/dev/null 2>&1 \
      || ls /sys/class/net | grep -qv "^lo$"; then
    echo "   network: STILL ACTIVE (abnormal)"
  else
    echo "   network: cut"
  fi'
echo "   client : /usr/bin/$BIN (${PKG_PATH##*/})"
echo
echo "Ready. Start the client:"
echo "  $ENGINE exec -d $CONTAINER bash -c 'export DISPLAY=:99 \\"
echo "      QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 \\"
echo "      DBUS_SESSION_BUS_ADDRESS=\$(cat /tmp/dbus.addr); exec /usr/bin/$BIN'"
