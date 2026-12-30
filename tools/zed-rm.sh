#!/usr/bin/env bash
#
# Deletes files from an archive **in the official client**, through its
# interface, and lets the client commit it. The counterpart of `oxzed rm`.
#
# Usage:
#   tools/zed-rm.sh <archive-in-container> <login> <password> <name>...
#
#   tools/zed-rm.sh /work/out/out.zed - 'ChangeMe!' notes.txt
#
# <name> is a name at the root of the archive, as the client lists it.
# <login> is the access to open the archive with, `-` for the client's own
# selection.
#
# "Delete" sits in the context menu of a file, which accessibility does not
# expose: it is clicked at DELETE_DX, DELETE_DY from the file.
#
set -euo pipefail
. "$(dirname "$0")/zed-lib.sh"

USAGE="usage: zed-rm.sh <archive-in-container> <login> <password> <name>..."
ARCHIVE=${1:?$USAGE}
LOGIN=${2:?$USAGE}
PASSWORD=${3:?$USAGE}
shift 3
[ $# -ge 1 ] || { echo "$USAGE" >&2; exit 1; }

echo "== removing from $ARCHIVE"
zed_open_as "$ARCHIVE" "$LOGIN" "$PASSWORD"

for name in "$@"; do
    at=$(centre_of "list item" "$name") \
        || { echo "   $name is not listed; the client lists: $(zed_listed | tr '\n' ' ')" >&2; exit 1; }
    x=${at% *}; y=${at#* }
    click_at "$x" "$y"
    sleep 1
    click_at "$x" "$y" 3
    sleep 1
    click_at $((x + DELETE_DX)) $((y + DELETE_DY))
    wait_for "Are you sure you want to delete \"$name\"" 10 \
        || { echo "   no confirmation for $name; check DELETE_DX/DELETE_DY" >&2; exit 1; }
    press "push button" "Yes"
    wait_gone "\[list item\] '$name'" 30 \
        || { echo "   $name is still listed" >&2; exit 1; }
    echo "   removed $name"
done

zed_close "$ARCHIVE"
