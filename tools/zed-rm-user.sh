#!/usr/bin/env bash
#
# Removes an access from an archive **in the official client**, through its
# interface, and lets the client commit it. The counterpart of
# `oxzed rm-user`.
#
# Usage:
#   tools/zed-rm-user.sh <archive-in-container> <login> <password> <login-to-remove>
#
#   tools/zed-rm-user.sh /work/out/out.zed alice 'ChangeMe!' bob
#
# <login> is the access to open the archive with, `-` for the client's own
# selection.
#
# The free edition refuses to change the accesses of an archive that another
# edition, or another tool, created: the script prints its message and stops.
#
set -euo pipefail
. "$(dirname "$0")/zed-lib.sh"

USAGE="usage: zed-rm-user.sh <archive-in-container> <login> <password> <login-to-remove>"
ARCHIVE=${1:?$USAGE}
LOGIN=${2:?$USAGE}
PASSWORD=${3:?$USAGE}
TARGET=${4:?$USAGE}

echo "== removing the access $TARGET from $ARCHIVE"
zed_open_as "$ARCHIVE" "$LOGIN" "$PASSWORD"
zed_access_dialog

press "table cell" "$TARGET" \
    || { echo "   the client lists no access $TARGET" >&2; exit 1; }
sleep 1
press "push button" "Remove"
sleep 2
# The client may ask to confirm.
if shows "\[push button\] 'Yes'"; then press "push button" "Yes"; sleep 1; fi
wait_gone "\[table cell\] '$TARGET'" 10 \
    || { echo "   the access is still listed; the client says:" >&2; client_says; exit 1; }

zed_access_confirm
echo "   removed the access $TARGET"
zed_close "$ARCHIVE"
