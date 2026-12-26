#!/usr/bin/env bash
#
# Creates an archive **in the official client**, through its interface, and
# leaves it in the container. This is how reference archives are made: the
# client has no command line beyond `zed_free [container.zed | -create]`.
#
# Usage:
#   tools/zed-create.sh <archive-in-container> <login> <password> <file-in-container>...
#
#   podman cp hello.txt zedrecon:/work/in/hello.txt
#   tools/zed-create.sh /work/out/ref.zed refuser 'ChangeMe!' /work/in/hello.txt
#   podman cp zedrecon:/work/out/ref.zed tests/fixtures/
#
# The first run on a fresh sandbox goes through the client's "personal access
# key" wizard, which is where <login> is set, for good: later runs only ask
# for the password, and <login> is then ignored.
#
# Written against ZED! FREE 2026.3.6. The toolbar is hand-drawn and not exposed
# to accessibility, so its "add files" button is clicked by coordinates
# (ADD_X, ADD_Y); everything else is found in the widget tree.
#
set -euo pipefail

# Same engine selection as tools/zed-open.sh; ENGINE may hold several words.
if [ -z "${ENGINE:-}" ]; then
  if [ -f /run/.containerenv ] || [ -f /.dockerenv ]; then
    if command -v distrobox-host-exec >/dev/null 2>&1; then
      ENGINE="distrobox-host-exec podman"
    elif command -v host-spawn >/dev/null 2>&1; then
      ENGINE="host-spawn podman"
    fi
  fi
fi
if [ -z "${ENGINE:-}" ]; then
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    ENGINE=docker
  elif command -v podman >/dev/null 2>&1; then ENGINE=podman
  elif command -v docker >/dev/null 2>&1; then ENGINE=docker
  else
    echo "no container engine found (docker or podman)." >&2
    exit 1
  fi
fi
read -r -a ENGINE_CMD <<< "$ENGINE"

CONTAINER=${CONTAINER:-zedrecon}
USAGE="usage: zed-create.sh <archive-in-container> <login> <password> <file-in-container>..."
ARCHIVE=${1:?$USAGE}
LOGIN=${2:?$USAGE}
PASSWORD=${3:?$USAGE}
shift 3
[ $# -ge 1 ] || { echo "$USAGE" >&2; exit 1; }

ADD_X=${ADD_X:-256}
ADD_Y=${ADD_Y:-135}

# Arguments reach the container as positional parameters, never spliced into
# the script text: a password or a path may hold quotes.
cexec() {
    local script=$1; shift
    "${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c "export DISPLAY=:99 \
        DBUS_SESSION_BUS_ADDRESS=\$(cat /tmp/dbus.addr); $script" _ "$@"
}
drive() { cexec 'python3 /usr/local/bin/zed_drive.py "$@"' "$@" 2>/dev/null || true; }
click() { drive click "$1" "$2" >/dev/null; }
# Whether the widget tree shows a pattern. The tree is captured first: under
# `pipefail`, a `grep -q` that stops reading early would fail the pipeline.
shows() { local tree; tree=$(drive dump); grep -q "$1" <<< "$tree"; }

# Centre of the n-th input field whose description matches a pattern.
field_centre() {
    drive fields | awk -v pat="$1" -v nth="${2:-1}" '
        $0 ~ pat { if (++n == nth) {
            for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
            print int(v["x"] + v["w"] / 2), int(v["y"] + v["h"] / 2); exit } }'
}
type_into() {    # <pattern> <nth> <text>: replaces the field's content
    local at; at=$(field_centre "$1" "$2")
    [ -n "$at" ] || { echo "   field not found: $1 #$2" >&2; return 1; }
    cexec 'xdotool mousemove $1 $2 click 1 key ctrl+a; xdotool type --delay 50 -- "$3"' \
        ${at% *} ${at#* } "$3"
    sleep 1
}
wait_for() {     # <pattern in the widget tree> [tries]
    for _ in $(seq 1 "${2:-20}"); do
        shows "$1" && return 0
        sleep 1
    done
    return 1
}

echo "== creating $ARCHIVE"
"${ENGINE_CMD[@]}" exec "$CONTAINER" pkill -x zed_free 2>/dev/null || true
sleep 2
if "${ENGINE_CMD[@]}" exec "$CONTAINER" test -e "$ARCHIVE"; then
    echo "   $ARCHIVE already exists in the container; remove it first." >&2
    exit 1
fi

"${ENGINE_CMD[@]}" exec -d "$CONTAINER" bash -c 'export DISPLAY=:99 \
    QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 LC_ALL=C.UTF-8 \
    DBUS_SESSION_BUS_ADDRESS=$(cat /tmp/dbus.addr); exec /usr/bin/zed_free -create' >/dev/null

# The free edition greets with a notice (one of several, picked at random);
# its dialog exists a moment before its button answers, hence the loop.
ready=""
for _ in $(seq 1 40); do
    if shows "Save As"; then ready=1; break; fi
    if shows "Thank you for using"; then click "push button" "OK"; fi
    sleep 1
done
[ -n "$ready" ] || { echo "   no 'Save As' dialog" >&2; exit 1; }
type_into "File name" 1 "$ARCHIVE"
click "push button" "Save"

# Either the key wizard (fresh sandbox) or the password dialog.
wait_for "Personal access key\|Enter the password" 20 \
    || { echo "   neither key wizard nor password dialog" >&2; exit 1; }
if shows "Personal access key"; then
    echo "   first run: setting the personal access key for login '$LOGIN'"
    click "push button" "Next >"; sleep 2
    click "radio button" "Password"; sleep 1
    click "push button" "Next >"; sleep 2
    # Fields are listed bottom-up: confirmation, password, then the user name.
    type_into "^\[text\]" 1 "$LOGIN"
    type_into "password text" 2 "$PASSWORD"
    type_into "password text" 1 "$PASSWORD"
    click "push button" "Next >"; sleep 3
    click "push button" "Finish"
else
    type_into "password text" 1 "$PASSWORD"
    click "push button" "OK"
fi

name=$(basename "$ARCHIVE")
wait_for "\[page tab\] '$name'" 30 || { echo "   the container did not open" >&2; exit 1; }
sleep 2

for f in "$@"; do
    cexec 'xdotool mousemove $1 $2 click 1' "$ADD_X" "$ADD_Y"
    wait_for "Files to add" 10 || { echo "   no file dialog; check ADD_X/ADD_Y" >&2; exit 1; }
    type_into "File name" 1 "$f"
    click "push button" "Open"
    # Encryption runs before the entry shows up; a large file takes a while.
    wait_for "\[list item\] '$(basename "$f")'" "${ADD_TRIES:-120}" \
        || { echo "   $f did not appear in the container" >&2; exit 1; }
    echo "   added $f"
done

# The client works on a hidden copy next to the archive and commits it when
# the tab closes. Its close button sits at the right end of the tab.
tab=$(drive geom "page tab" "$name" | sed -n 's/.*x=\([0-9]*\) y=\([0-9]*\) w=\([0-9]*\) h=\([0-9]*\).*/\1 \2 \3 \4/p' | head -1)
[ -n "$tab" ] || { echo "   tab not found" >&2; exit 1; }
read -r tx ty tw th <<< "$tab"
tmp="$(dirname "$ARCHIVE")/.$name.tmp"
for dx in 12 16 8 20; do
    cexec 'xdotool mousemove $1 $2 click 1' $((tx + tw - dx)) $((ty + th / 2))
    for _ in $(seq 1 20); do
        sleep 1
        "${ENGINE_CMD[@]}" exec "$CONTAINER" test -e "$tmp" || break 2
    done
done
if "${ENGINE_CMD[@]}" exec "$CONTAINER" test -e "$tmp"; then
    echo "   the tab did not close: $tmp is still there, the archive is not committed" >&2
    exit 1
fi
"${ENGINE_CMD[@]}" exec "$CONTAINER" pkill -x zed_free 2>/dev/null || true
echo "   written: $("${ENGINE_CMD[@]}" exec "$CONTAINER" stat -c '%n (%s bytes)' "$ARCHIVE")"
