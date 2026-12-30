#!/usr/bin/env bash
#
# Changes the password of an access **in the official client**, through its
# interface, and lets the client commit it. The counterpart of
# `oxzed passwd`.
#
# Usage:
#   tools/zed-passwd.sh <archive-in-container> <login> <password> <new-password>
#
#   tools/zed-passwd.sh /work/out/out.zed alice 'ChangeMe!' 'Another-One-7'
#
# <login> is both the access the archive is opened with and the one whose
# password changes; it has to be named, since it is picked in the list.
#
# "Change password..." sits in the context menu of an access, which
# accessibility does not expose: it is reached by its mnemonic, the key `c`.
#
# The free edition refuses to change the accesses of an archive that another
# edition, or another tool, created: the script prints its message and stops.
#
set -euo pipefail
. "$(dirname "$0")/zed-lib.sh"

USAGE="usage: zed-passwd.sh <archive-in-container> <login> <password> <new-password>"
ARCHIVE=${1:?$USAGE}
LOGIN=${2:?$USAGE}
PASSWORD=${3:?$USAGE}
NEW_PASSWORD=${4:?$USAGE}
[ "$LOGIN" != "-" ] || { echo "   name the access whose password changes" >&2; exit 1; }

echo "== changing the password of $LOGIN in $ARCHIVE"
zed_open_as "$ARCHIVE" "$LOGIN" "$PASSWORD"
zed_access_dialog

at=$(centre_of "table cell" "$LOGIN") \
    || { echo "   the client lists no access $LOGIN" >&2; exit 1; }
click_at ${at% *} ${at#* }
sleep 1
click_at ${at% *} ${at#* } 3
sleep 1
cexec 'xdotool key c'
wait_for "\[dialog\] 'Change password'" 10 \
    || { echo "   no dialog to change the password" >&2; exit 1; }
sleep 1
type_into "password text" 1 "$PASSWORD"
type_into "password text" 2 "$NEW_PASSWORD"
type_into "password text" 3 "$NEW_PASSWORD"
press "push button" "OK"
if ! wait_gone "\[dialog\] 'Change password'" 10; then
    echo "   the password was not changed; the client says:" >&2
    client_says
    exit 1
fi

zed_access_confirm
echo "   changed the password of $LOGIN"
zed_close "$ARCHIVE"
