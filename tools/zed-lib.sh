# Shared by the scripts that drive the official client on an archive that
# already exists: zed-add.sh, zed-rm.sh, zed-extract.sh, zed-info.sh,
# zed-add-user.sh, zed-rm-user.sh and zed-passwd.sh. Sourced, not run.
#
# Each of those scripts does the same three things: open the archive as a
# given user, act on it through the interface, and close its tab, which is
# when the client commits its hidden working copy to the archive.
#
# Written against ZED! FREE 2026.3.6. The toolbar is hand-drawn and not
# exposed to accessibility, so its buttons are clicked by coordinates; so are
# the two context menus. Every one of them can be moved from the environment
# if another version lays the window out differently:
#
#   ADD_X      ADD_Y       "add files" button
#   EXTRACT_X  EXTRACT_Y   "extract" button
#   INFO_X     INFO_Y      "properties" button
#   ACCESS_X   ACCESS_Y    "access" button
#   DELETE_DX  DELETE_DY   "Delete" in a file's context menu, from the click
#
# Everything else is found in the widget tree.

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

ADD_X=${ADD_X:-256};         ADD_Y=${ADD_Y:-135}
EXTRACT_X=${EXTRACT_X:-332}; EXTRACT_Y=${EXTRACT_Y:-135}
INFO_X=${INFO_X:-370};       INFO_Y=${INFO_Y:-135}
ACCESS_X=${ACCESS_X:-465};   ACCESS_Y=${ACCESS_Y:-135}
DELETE_DX=${DELETE_DX:-40};  DELETE_DY=${DELETE_DY:-143}

in_container() { "${ENGINE_CMD[@]}" exec "$CONTAINER" "$@"; }

# Arguments reach the container as positional parameters, never spliced into
# the script text: a password or a path may hold quotes.
cexec() {
    local script=$1; shift
    "${ENGINE_CMD[@]}" exec "$CONTAINER" bash -c "export DISPLAY=:99 \
        DBUS_SESSION_BUS_ADDRESS=\$(cat /tmp/dbus.addr); $script" _ "$@"
}
drive() { cexec 'python3 /usr/local/bin/zed_drive.py "$@"' "$@" 2>/dev/null || true; }
click_at() { cexec 'xdotool mousemove $1 $2 click ${3:-1}' "$@"; }
# Whether the widget tree shows a pattern. The tree is captured first: under
# `pipefail`, a `grep -q` that stops reading early would fail the pipeline.
shows() { local tree; tree=$(drive dump); grep -q "$1" <<< "$tree"; }
wait_for() {     # <pattern in the widget tree> [tries]
    for _ in $(seq 1 "${2:-20}"); do
        shows "$1" && return 0
        sleep 1
    done
    return 1
}
wait_gone() {    # <pattern in the widget tree> [tries]
    for _ in $(seq 1 "${2:-20}"); do
        shows "$1" || return 0
        sleep 1
    done
    return 1
}

# Centre of the widget of that role whose name is exactly <name>. zed_drive.py
# matches a name by substring, so that "Add" also finds "Add...": the exact
# one is picked here, and the last of several, which is the one in the
# dialog opened last.
centre_of() {    # <role> <name>
    drive geom "$1" "$2" | awk -v want="$1 '$2' -> " '
        index($0, want) == 1 { line = $0 }
        END { if (line == "") exit 1
              n = split(line, part, " -> "); split(part[n], kv, /[ =]/)
              print int(kv[2] + kv[6] / 2), int(kv[4] + kv[8] / 2) }'
}
# Clicks a widget through accessibility, by a name no other widget on screen
# contains. The buttons of the file dialogs want this: a click at their
# coordinates, right after typing a path, only closes the completion list.
activate() {     # <role> <name>
    drive click "$1" "$2" >/dev/null
}
press() {        # <role> <name>: clicks it where it is drawn
    local at; at=$(centre_of "$1" "$2") || { echo "   not on screen: [$1] '$2'" >&2; return 1; }
    click_at ${at% *} ${at#* }
}

# Centre of the n-th input field of a kind, from the top of the screen down:
# the tree lists the fields of one dialog top-down and of another bottom-up.
field_centre() { # <"text"|"password text"> <nth>
    drive fields | awk -v kind="[$1]" -v nth="$2" '
        index($0, kind) == 1 {
            delete v
            for (i = 1; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
            print v["y"], int(v["x"] + v["w"] / 2), int(v["y"] + v["h"] / 2) }' \
        | sort -n | awk -v nth="$2" 'NR == nth { print $2, $3 }'
}
type_into() {    # <"text"|"password text"> <nth> <text>: replaces the content
    local at; at=$(field_centre "$1" "$2")
    [ -n "$at" ] || { echo "   field not found: $1 #$2" >&2; return 1; }
    cexec 'xdotool mousemove $1 $2 click 1 key ctrl+a; xdotool type --delay 50 -- "$3"' \
        ${at% *} ${at#* } "$3"
    sleep 1
}

# What the client says, for the error messages: its visible labels.
client_says() {
    drive dump | grep -E "V \[label\]" | grep -v "Drop a ZED" | sed 's/^ */     /' >&2 || true
}

# Opens <archive> as <login> ("-" leaves the client's selection alone) and
# waits for its tab. Stops the script when the client refuses the archive,
# the user name or the password.
#
# When the client reports an alteration, it asks whether to open the archive
# all the same. The script stops there, unless ZED_ALTERED=open: it then
# answers "Yes", the archive opens read-only, and ZED_READ_ONLY is set to 1.
zed_open_as() {  # <archive-in-container> <login> <password>
    local archive=$1 login=$2 password=$3
    ZED_NAME=$(basename "$archive")
    in_container pkill -x zed_free 2>/dev/null || true
    sleep 2
    in_container test -e "$archive" \
        || { echo "   $archive is not in the container; copy it there first." >&2; exit 1; }

    "${ENGINE_CMD[@]}" exec -d "$CONTAINER" bash -c 'export DISPLAY=:99 \
        QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 LC_ALL=C.UTF-8 \
        DBUS_SESSION_BUS_ADDRESS=$(cat /tmp/dbus.addr); exec /usr/bin/zed_free "$1"' _ "$archive" >/dev/null

    # No password field after a minute: the client refused the archive before
    # asking, and its message is the thing to read.
    local ready=""
    for _ in $(seq 1 60); do
        if drive fields | grep -q "password text"; then ready=1; break; fi
        if shows "Thank you for using"; then drive click "push button" "OK" >/dev/null; fi
        sleep 1
    done
    if [ -z "$ready" ]; then
        echo "   no password dialog; the client says:" >&2
        client_says
        exit 1
    fi

    if [ "$login" != "-" ]; then
        type_into "text" 1 "$login"
    fi
    type_into "password text" 1 "$password"
    press "push button" "OK"
    sleep 3
    ZED_READ_ONLY=""
    if shows "alterat\|unauthorized"; then
        if [ "${ZED_ALTERED:-}" != "open" ]; then
            echo "   the client reports the archive as altered: it would open read-only" >&2
            echo "   (ZED_ALTERED=open answers \"Yes\" and goes on)" >&2
            exit 1
        fi
        echo "   the client reports the archive as altered; opening it all the same"
        press "push button" "Yes"
        ZED_READ_ONLY=1
    fi
    if ! wait_for "\[page tab\] '$ZED_NAME'" 30; then
        echo "   the container did not open; the client says:" >&2
        client_says
        exit 1
    fi
    sleep 2
}

# The names the client lists, one per line. The icon view exposes list items.
zed_listed() {
    drive dump | sed -n "s/^ *V \[list item\] '\(.*\)'$/\1/p"
}

# Closes the tab, which is when the client commits its hidden working copy
# to the archive, then stops the client. The close button sits at the right
# end of the tab.
zed_close() {    # <archive-in-container>
    local archive=$1 tab tx ty tw th tmp
    tab=$(drive geom "page tab" "$ZED_NAME" | sed -n 's/.*x=\([0-9]*\) y=\([0-9]*\) w=\([0-9]*\) h=\([0-9]*\).*/\1 \2 \3 \4/p' | head -1)
    [ -n "$tab" ] || { echo "   tab not found" >&2; exit 1; }
    read -r tx ty tw th <<< "$tab"
    tmp="$(dirname "$archive")/.$ZED_NAME.tmp"
    for dx in 12 16 8 20; do
        click_at $((tx + tw - dx)) $((ty + th / 2))
        for _ in $(seq 1 20); do
            sleep 1
            in_container test -e "$tmp" || break 2
        done
    done
    if in_container test -e "$tmp"; then
        echo "   the tab did not close: $tmp is still there, the archive is not committed" >&2
        exit 1
    fi
    in_container pkill -x zed_free 2>/dev/null || true
    echo "   written: $(in_container stat -c '%n (%s bytes)' "$archive")"
}

# Opens the "Access" dialog of the open archive.
zed_access_dialog() {
    click_at "$ACCESS_X" "$ACCESS_Y"
    wait_for "Accesses to this encrypted container" 10 \
        || { echo "   no access dialog; check ACCESS_X/ACCESS_Y" >&2; exit 1; }
    sleep 1
}

# Confirms the "Access" dialog. The client applies the change then, and may
# refuse it: the free edition does not change the accesses of an archive that
# another edition, or another tool, created.
zed_access_confirm() {
    press "push button" "OK"
    sleep 3
    if shows "Cannot change accesses\|Access update failed"; then
        echo "   the client refuses the change:" >&2
        drive dump | grep -E "V \[label\] .Cannot" | sed 's/^ */     /' >&2
        press "push button" "OK" || true
        sleep 1
        press "push button" "Cancel" || true
        sleep 1
        in_container pkill -x zed_free 2>/dev/null || true
        exit 1
    fi
    wait_gone "Accesses to this encrypted container" 20 \
        || { echo "   the access dialog did not close; the client says:" >&2; client_says; exit 1; }
}
