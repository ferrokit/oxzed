#!/usr/bin/env bash
#
# Adds a password access to an archive **in the official client**, through
# its interface, and lets the client commit it. The counterpart of
# `oxzed add-user`.
#
# Usage:
#   tools/zed-add-user.sh <archive-in-container> <login> <password> <new-login> <new-password>
#
#   tools/zed-add-user.sh /work/out/out.zed - 'ChangeMe!' bob 'Bob-Pw-42'
#
# <login> is the access to open the archive with, `-` for the client's own
# selection. The client has its own rules for <new-password>, shown in the
# dialog: six characters at least on a default installation.
#
# The free edition refuses to change the accesses of an archive that another
# edition, or another tool, created: the script prints its message and stops.
#
set -euo pipefail
. "$(dirname "$0")/zed-lib.sh"

USAGE="usage: zed-add-user.sh <archive-in-container> <login> <password> <new-login> <new-password>"
ARCHIVE=${1:?$USAGE}
LOGIN=${2:?$USAGE}
PASSWORD=${3:?$USAGE}
NEW_LOGIN=${4:?$USAGE}
NEW_PASSWORD=${5:?$USAGE}

echo "== adding the access $NEW_LOGIN to $ARCHIVE"
zed_open_as "$ARCHIVE" "$LOGIN" "$PASSWORD"
zed_access_dialog

press "push button" "Add..."
wait_for "Add access to" 10 || { echo "   no dialog to add an access" >&2; exit 1; }
sleep 1
type_into "text" 1 "$NEW_LOGIN"
type_into "password text" 1 "$NEW_PASSWORD"
type_into "password text" 2 "$NEW_PASSWORD"
press "push button" "Add"
if ! wait_for "\[table cell\] '$NEW_LOGIN'" 10; then
    echo "   the access was not added; the client says:" >&2
    client_says
    exit 1
fi
wait_gone "Add access to" 5 || press "push button" "Close"

zed_access_confirm
echo "   added the access $NEW_LOGIN"
zed_close "$ARCHIVE"
