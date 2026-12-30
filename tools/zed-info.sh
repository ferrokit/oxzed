#!/usr/bin/env bash
#
# Prints what **the official client** shows of an archive: the names it
# lists, and its "Properties" window, which holds the creation date, the
# encryption, the "Created by" line and the result of its verification. The
# counterpart of `oxzed list`.
#
# Usage:
#   tools/zed-info.sh <archive-in-container> <login> <password>
#
# <login> is the access to open the archive with, `-` for the client's own
# selection. The archive is not modified.
#
set -euo pipefail
. "$(dirname "$0")/zed-lib.sh"

USAGE="usage: zed-info.sh <archive-in-container> <login> <password>"
ARCHIVE=${1:?$USAGE}
LOGIN=${2:?$USAGE}
PASSWORD=${3:?$USAGE}

echo "== $ARCHIVE"
zed_open_as "$ARCHIVE" "$LOGIN" "$PASSWORD"
echo "   listed: $(zed_listed | tr '\n' ' ')"

click_at "$INFO_X" "$INFO_Y"
wait_for "\[dialog\] 'Properties'" 10 || { echo "   no properties window; check INFO_X/INFO_Y" >&2; exit 1; }
sleep 1
# The labels come in the order of the tree, titles and values apart.
drive dump | sed -n "/\[dialog\] 'Properties'/,\$p" | sed -n "s/^ *V \[label\] '\(.*\)'$/   property: \1/p"
press "push button" "OK"
sleep 1

zed_close "$ARCHIVE"
