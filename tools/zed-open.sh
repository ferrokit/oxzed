#!/usr/bin/env bash
#
# Opens an archive in the official client and reports what the client says.
#
# This is the **oracle run** automated: start the client on one archive, enter
# the password, then read the widget tree to find out whether the client
# accepted the archive silently, warned about an alteration, or refused it.
#
# Doing it by hand invites a mistake made twice: concluding from the password dialog alone, before the archive has
# actually opened. This script always goes all the way through and prints the
# evidence it based its verdict on.
#
# Usage:
#   tools/zed-open.sh <archive-inside-the-container> <password>
#
# The archive must already be in the container, e.g.:
#   podman cp out.zed zedrecon:/work/oracle/out.zed   (or docker cp)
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
ARCHIVE=${1:?usage: zed-open.sh <archive-in-container> <password>}
PASSWORD=${2:?usage: zed-open.sh <archive-in-container> <password>}

# Inside the container, every command needs the display and the accessibility
# bus; `drive` wraps that so the rest reads cleanly.
cexec() { "${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c "export DISPLAY=:99 \
    DBUS_SESSION_BUS_ADDRESS=\$(cat /tmp/dbus.addr); $1"; }
drive() { cexec "python3 /usr/local/bin/zed_drive.py $1"; }

echo "== $ARCHIVE"

"${ENGINE_CMD[@]}" exec "$CONTAINER" pkill -x zed_free 2>/dev/null || true
sleep 2

launch="exec /usr/bin/zed_free '$ARCHIVE'"

"${ENGINE_CMD[@]}" exec -d "$CONTAINER" bash -c "export DISPLAY=:99 \
    QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 LC_ALL=C.UTF-8 \
    DBUS_SESSION_BUS_ADDRESS=\$(cat /tmp/dbus.addr); \
    $launch"

# The client takes a few seconds to show its dialog natively, some twenty
# under emulation.
echo -n "   waiting for the password dialog"
field=""
for _ in $(seq 1 "${TRIES:-24}"); do
    sleep 3
    echo -n "."
    field=$(drive fields 2>/dev/null | awk '/password text/ {print $3, $4, $5, $6; exit}' || true)
    [ -n "$field" ] && break
done
echo

if [ -z "$field" ]; then
    echo "   NO PASSWORD DIALOG: the client refused the archive before asking."
    echo "   Visible dialogs and labels:"
    drive dump 2>/dev/null | grep -E "^\s*V \[(dialog|label)\]" | sed 's/^/     /' || true
    exit 0
fi

# Coordinates come from the widget tree, never hard-coded: the dialog is not
# laid out identically from one archive name to the next.
x=$(echo "$field" | sed -n 's/.*x=\([0-9]*\).*/\1/p')
y=$(echo "$field" | sed -n 's/.*y=\([0-9]*\).*/\1/p')
w=$(echo "$field" | sed -n 's/.*w=\([0-9]*\).*/\1/p')
h=$(echo "$field" | sed -n 's/.*h=\([0-9]*\).*/\1/p')
cexec "xdotool mousemove $((x + w / 2)) $((y + h / 2)) click 1"
sleep 1
cexec "xdotool type --delay 80 -- '$PASSWORD'"
sleep 1
drive 'click "push button" "OK"' >/dev/null

# The alteration warning appears after the password, and the catalog is parsed
# after that again: leave time for both.
sleep "${SETTLE:-25}"

dump=$(drive dump 2>/dev/null || true)
title=$(echo "$dump" | sed -n 's/.*\[frame\] .\(ZEDFREE[^'"'"']*\).*/\1/p' | head -1)
dialogs=$(echo "$dump" | grep -E "^\s*V \[(dialog|label)\]" | sed 's/^\s*//' || true)
files=$(echo "$dump" | grep -E "^\s*V \[list item\]" | sed 's/^\s*V \[list item\] //' || true)

echo "   window title : ${title:-(none)}"

verdict="ACCEPTED SILENTLY"
if echo "$dialogs" | grep -qi "alterat\|read only\|unauthorized"; then
    verdict="ALTERATION WARNING"
elif echo "$dialogs" | grep -qi "invalid\|error\|cannot\|not supported"; then
    verdict="REFUSED"
fi
echo "   verdict      : $verdict"

if [ -n "$files" ]; then
    echo "   listed       : $(echo "$files" | tr '\n' ' ')"
else
    echo "   listed       : nothing"
fi

echo "   dialogs and labels on screen:"
echo "$dialogs" | sed 's/^/     /'
