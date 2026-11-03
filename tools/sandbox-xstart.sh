#!/usr/bin/env bash
#
# Starts the graphical stack in the container. Rerun after every container
# restart: only the filesystem persists, background processes die.
#
# Each component answers a specific failure met along the way:
#   Xvfb      : the client aborts (signal 6) without an X server, and
#               QT_QPA_PLATFORM=offscreen is not enough.
#   openbox   : without a window manager, there is no _NET_ACTIVE_WINDOW,
#               so focus and clicks do not work.
#   xcompmgr  : without a compositor, translucent windows render black.
#   at-spi    : dialogs do not paint under emulation anyway; accessibility
#               is what makes them readable.
#
set -euo pipefail

pkill -f zed_free 2>/dev/null || true
pkill Xvfb 2>/dev/null || true
pkill openbox 2>/dev/null || true
pkill xcompmgr 2>/dev/null || true
pkill -f at-spi 2>/dev/null || true
sleep 1

Xvfb :99 -screen 0 1280x900x24 >/dev/null 2>&1 &
sleep 5

export DISPLAY=:99
openbox >/dev/null 2>&1 &
sleep 2
xcompmgr -n >/dev/null 2>&1 &
sleep 1

# The accessibility bus lives in its own dbus session, whose address is
# written to /tmp/dbus.addr so that other commands can find it.
dbus-run-session -- bash -c '
  echo "$DBUS_SESSION_BUS_ADDRESS" > /tmp/dbus.addr
  /usr/libexec/at-spi-bus-launcher --launch-immediately 2>/dev/null \
    || /usr/lib/at-spi2-core/at-spi-bus-launcher --launch-immediately
  sleep infinity' >/dev/null 2>&1 &

sleep 6
exec sleep infinity
