#!/usr/bin/env bash
#
# Adds files to an existing archive **in the official client**, through its
# interface, and lets the client commit it. The counterpart of `oxzed add`,
# and the other half of tools/zed-create.sh.
#
# Usage:
#   tools/zed-add.sh <archive-in-container> <login> <password> [file-in-container]...
#
#   podman cp out.zed zedrecon:/work/out/out.zed
#   podman cp more.txt zedrecon:/work/in/more.txt
#   tools/zed-add.sh /work/out/out.zed alice 'ChangeMe!' /work/in/more.txt
#   podman cp zedrecon:/work/out/out.zed .
#
# <login> is the access to open the archive with: the client selects the
# first one by itself, and answers "This password is incorrect" to the
# password of another. Give `-` to leave its selection alone.
#
# Without a file, the archive is only opened as that user and closed again,
# and the names the client lists are printed.
#
# tools/zed-lib.sh holds what the scripts of this family share, and the
# coordinates that can be moved from the environment.
#
set -euo pipefail
. "$(dirname "$0")/zed-lib.sh"

USAGE="usage: zed-add.sh <archive-in-container> <login> <password> [file-in-container]..."
ARCHIVE=${1:?$USAGE}
LOGIN=${2:?$USAGE}
PASSWORD=${3:?$USAGE}
shift 3

echo "== adding to $ARCHIVE"
zed_open_as "$ARCHIVE" "$LOGIN" "$PASSWORD"
echo "   listed: $(zed_listed | tr '\n' ' ')"

for f in "$@"; do
    click_at "$ADD_X" "$ADD_Y"
    wait_for "Files to add" 10 || { echo "   no file dialog; check ADD_X/ADD_Y" >&2; exit 1; }
    type_into "text" 1 "$f"
    activate "push button" "Open"
    # Encryption runs before the entry shows up; a large file takes a while.
    wait_for "\[list item\] '$(basename "$f")'" "${ADD_TRIES:-120}" \
        || { echo "   $f did not appear in the container" >&2; exit 1; }
    echo "   added $f"
done

zed_close "$ARCHIVE"
