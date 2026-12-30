#!/usr/bin/env bash
#
# Extracts everything an archive holds **in the official client**, through
# its interface, into a directory of the container. The counterpart of
# `oxzed extract`: what the client decrypts can then be compared, byte for
# byte, with what went in.
#
# Usage:
#   tools/zed-extract.sh <archive-in-container> <login> <password> <directory-in-container>
#
#   tools/zed-extract.sh /work/out/out.zed - 'ChangeMe!' /work/x
#   podman cp zedrecon:/work/x ./from-client
#
# The directory must not exist, or be empty: the client asks before it
# replaces a file, and nothing here answers. <login> is the access to open
# the archive with, `-` for the client's own selection.
#
# The archive is not modified, and the tab is closed like any other.
#
set -euo pipefail
. "$(dirname "$0")/zed-lib.sh"

USAGE="usage: zed-extract.sh <archive-in-container> <login> <password> <directory-in-container>"
ARCHIVE=${1:?$USAGE}
LOGIN=${2:?$USAGE}
PASSWORD=${3:?$USAGE}
DEST=${4:?$USAGE}

echo "== extracting $ARCHIVE to $DEST"
if in_container sh -c '[ -e "$1" ] && [ -n "$(ls -A "$1")" ]' _ "$DEST"; then
    echo "   $DEST is not empty in the container; remove it first." >&2
    exit 1
fi
in_container mkdir -p "$DEST"

zed_open_as "$ARCHIVE" "$LOGIN" "$PASSWORD"
expected=$(zed_listed | wc -l)

click_at "$EXTRACT_X" "$EXTRACT_Y"
wait_for "Extract files to" 10 || { echo "   no directory dialog; check EXTRACT_X/EXTRACT_Y" >&2; exit 1; }
type_into "text" 1 "$DEST"
activate "push button" "Choose"
wait_gone "Extract files to" 20 || { echo "   the directory dialog did not close" >&2; exit 1; }

# Decryption runs after the dialog closes. It is over when every entry of the
# root is there and the directory has stopped growing.
size=""
for _ in $(seq 1 "${EXTRACT_TRIES:-180}"); do
    sleep 2
    now=$(in_container sh -c 'ls -A "$1" | wc -l; du -sb "$1" | cut -f1' _ "$DEST" | tr '\n' ' ')
    if [ "${now%% *}" -ge "$expected" ] && [ "$now" = "$size" ]; then break; fi
    size=$now
done
# A message of the client at this point is about a file it could not write.
if shows "\[label\] '[^']*\(rror\|annot\|ailed\)"; then
    echo "   the client says:" >&2
    client_says
    exit 1
fi
echo "   extracted $(in_container sh -c 'ls -A "$1" | wc -l' _ "$DEST") of $expected entries of the root"

zed_close "$ARCHIVE"
