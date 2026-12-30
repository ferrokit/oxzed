#!/usr/bin/env bash
#
# Plays a set of cases that confront oxzed with the official client: each
# command of oxzed is followed by the client reading the result, and each
# action of the client by oxzed reading it. What comes out of an archive is
# compared, byte for byte, with what went in.
#
# Usage:
#   tools/zed-campaign.sh             every case
#   tools/zed-campaign.sh <case>...   those cases
#   tools/zed-campaign.sh --list      the cases, one per line
#
# The client is driven by the scripts of this directory (zed-create.sh,
# zed-add.sh, zed-rm.sh, zed-extract.sh, zed-info.sh, zed-add-user.sh,
# zed-rm-user.sh, zed-passwd.sh, zed-open.sh), in the sandbox that
# tools/sandbox-setup.sh builds.
#
# Environment:
#   OXZED          the oxzed binary; target/release/oxzed by default
#   TAMPER         the tamper example, for the altered* cases;
#                  target/release/examples/tamper by default
#   ZED_PASSWORD   password of the sandbox's personal access key, which the
#                  client gives to the archives it creates; ChangeMe! by default
#   ENGINE, CONTAINER and the coordinates: see tools/zed-lib.sh
#
# The work is kept: a directory of the host, printed at the start, holds the
# archives and one log per case, and /work/campaign/<run> in the container
# holds what the client saw.
#
# A line says `step` for an action that prepares or changes an archive, and
# `ok` for a check: something read back and compared with what was expected.
# Only checks are counted as such; a step that fails is a failure all the
# same. The exit status is the number of failures.
#
# A case costs between one and ten runs of the client, half a minute each.
#
set -uo pipefail
TOOLS=$(cd "$(dirname "$0")" && pwd)
. "$TOOLS/zed-lib.sh"

OXZED=${OXZED:-$TOOLS/../target/release/oxzed}
TAMPER=${TAMPER:-$TOOLS/../target/release/examples/tamper}
ZED_PASSWORD=${ZED_PASSWORD:-ChangeMe!}
P1='ChangeMe!'; P2='Second-Pw-2026'; PB='Bob-Pw-42'

CASES="oxzed-create oxzed-create-aes256 oxzed-create-pbkdf2 oxzed-add oxzed-rm
oxzed-add-user oxzed-passwd oxzed-rm-user
client-create client-add client-rm client-add-user client-passwd client-rm-user
client-access-aes256 alternate
altered altered-seal-filler altered-no-seal-key altered-access-field"

if [ "${1:-}" = "--list" ]; then printf '%s\n' $CASES; exit 0; fi
[ -x "$OXZED" ] || { echo "no oxzed binary at $OXZED: cargo build --release, or set OXZED" >&2; exit 1; }

RUN=$(date +%Y%m%d-%H%M%S)
HOST=$(mktemp -d "${TMPDIR:-/tmp}/zed-campaign-$RUN.XXXX")
BOX=/work/campaign/$RUN
in_container mkdir -p "$BOX/in" || { echo "the sandbox does not answer" >&2; exit 1; }
echo "run $RUN: host $HOST, container $BOX"

# --- the files that go in ---------------------------------------------------
mkdir -p "$HOST/in"
printf 'first note\n' > "$HOST/in/a.txt"
printf 'caf\xc3\xa9\n' > "$HOST/in/c.txt"
head -c 1600000 /dev/urandom > "$HOST/in/big.bin"     # more than one seal segment
head -c 30000 /dev/urandom > "$HOST/in/d.bin"
printf 'a later note\n' > "$HOST/in/e.txt"
printf 'the last note\n' > "$HOST/in/f.txt"
for f in "$HOST"/in/*; do "${ENGINE_CMD[@]}" cp "$f" "$CONTAINER:$BOX/in/$(basename "$f")"; done

# --- helpers ----------------------------------------------------------------
FAILED=0; CHECKS=0; STEPS=0; CASE=""; D=""; B=""; LOG=/dev/null
step() { STEPS=$((STEPS + 1)); echo "   step  $*"; }
ok()   { CHECKS=$((CHECKS + 1)); echo "   ok    $*"; }
fail() { FAILED=$((FAILED + 1)); echo "   FAIL  $*"; }

# expect <files of in/>...: what the archive must hold from now on
expect() { rm -rf "$D/expected"; mkdir -p "$D/expected"; for f in "$@"; do cp "$HOST/in/$f" "$D/expected/"; done; }

# ox <label> <stdin lines> <oxzed arguments>...: an oxzed command that must succeed
ox() { local label=$1 input=$2; shift 2
    if printf '%b' "$input" | "$OXZED" "$@" >> "$LOG" 2>&1; then step "oxzed $label"
    else fail "oxzed $label (see $LOG)"; fi; }

# ox_accepts <label> <stdin lines> <oxzed arguments>...: the same, as a check
ox_accepts() { local label=$1 input=$2; shift 2
    if printf '%b' "$input" | "$OXZED" "$@" >> "$LOG" 2>&1; then ok "oxzed $label"
    else fail "oxzed $label (see $LOG)"; fi; }

push() { "${ENGINE_CMD[@]}" cp "$D/$1" "$CONTAINER:$B/$1"; }
pull() { "${ENGINE_CMD[@]}" cp "$CONTAINER:$B/$1" "$D/$1"; }

# client <label> <script> <arguments>...: a client script that must succeed.
# The archive is sent before and fetched after.
client() { local label=$1 script=$2 archive=$3; shift 3
    push "$archive"
    if "$TOOLS/$script" "$B/$archive" "$@" >> "$LOG" 2>&1; then step "client $label"; pull "$archive"
    else fail "client $label (see $LOG)"; fi; }

# client_refuses <label> <pattern> <script> <archive> <arguments>...: a client
# script that must fail, with that message of the client in its output
client_refuses() { local label=$1 pattern=$2 script=$3 archive=$4; shift 4
    push "$archive"
    local out; out=$("$TOOLS/$script" "$B/$archive" "$@" 2>&1); local r=$?
    printf '%s\n' "$out" >> "$LOG"
    if [ $r -ne 0 ] && grep -q "$pattern" <<< "$out"; then ok "client $label"
    else fail "client $label: expected a refusal saying '$pattern' (see $LOG)"; fi; }

# ox_reads <archive> <login> <password>: oxzed extracts everything, without a
# warning, and it is what was expected
ox_reads() { local archive=$1 login=$2 password=$3 args=()
    [ "$login" != "-" ] && args=(-l "$login")
    rm -rf "$D/from-oxzed"
    if ! printf '%s\n' "$password" | "$OXZED" extract "$D/$archive" -o "$D/from-oxzed" --password-stdin "${args[@]}" > "$D/extract.out" 2> "$D/extract.err"; then
        cat "$D/extract.err" >> "$LOG"; fail "oxzed reads $archive as $login: $(tail -1 "$D/extract.err")"; return; fi
    cat "$D/extract.err" >> "$LOG"
    if grep -q "warning" "$D/extract.err"; then fail "oxzed reads $archive as $login: $(grep -m1 warning "$D/extract.err")"; return; fi
    if diff -r "$D/from-oxzed" "$D/expected" >> "$LOG" 2>&1; then ok "oxzed reads $archive as $login: $(ls "$D/expected" | wc -l) files identical"
    else fail "oxzed reads $archive as $login: not what went in (see $LOG)"; fi; }

# ox_refuses <label> <pattern> <stdin lines> <oxzed arguments>...
ox_refuses() { local label=$1 pattern=$2 input=$3; shift 3
    local out; out=$(printf '%b' "$input" | "$OXZED" "$@" 2>&1); local r=$?
    printf '%s\n' "$out" >> "$LOG"
    if [ $r -ne 0 ] && grep -q "$pattern" <<< "$out"; then ok "oxzed $label"
    else fail "oxzed $label: expected a refusal saying '$pattern' (see $LOG)"; fi; }

# client_reads <archive> <login> <password>: the client extracts everything,
# and it is what was expected
N=0
client_reads() { local archive=$1 login=$2 password=$3; N=$((N + 1)); local x="x$N"
    push "$archive"
    if ! "$TOOLS/zed-extract.sh" "$B/$archive" "$login" "$password" "$B/$x" >> "$LOG" 2>&1; then
        fail "client reads $archive as $login (see $LOG)"; return; fi
    rm -rf "$D/from-client"
    "${ENGINE_CMD[@]}" cp "$CONTAINER:$B/$x" "$D/from-client"
    chmod -R u+rwX "$D/from-client"
    if diff -r "$D/from-client" "$D/expected" >> "$LOG" 2>&1; then ok "client reads $archive as $login: $(ls "$D/expected" | wc -l) files identical"
    else fail "client reads $archive as $login: not what went in (see $LOG)"; fi; }

# client_shows <archive> <login> <password> <pattern>...: the client's
# listing and "Properties" window hold each pattern
client_shows() { local archive=$1 login=$2 password=$3; shift 3
    push "$archive"
    local out; out=$("$TOOLS/zed-info.sh" "$B/$archive" "$login" "$password" 2>&1) || { printf '%s\n' "$out" >> "$LOG"; fail "client shows $archive (see $LOG)"; return; }
    printf '%s\n' "$out" >> "$LOG"
    local pattern; for pattern in "$@"; do
        if grep -q "$pattern" <<< "$out"; then ok "client shows: $pattern"; else fail "client shows: no '$pattern' (see $LOG)"; fi
    done; }

# client_verdict <archive> <password> <pattern>...: what zed-open.sh
# concludes, and reports of the client's messages, holds each pattern
client_verdict() { local archive=$1 password=$2; shift 2
    push "$archive"
    local out; out=$("$TOOLS/zed-open.sh" "$B/$archive" "$password" 2>&1); printf '%s\n' "$out" >> "$LOG"
    local pattern; for pattern in "$@"; do
        if grep -q "$pattern" <<< "$out"; then ok "client verdict on $archive: $pattern"
        else fail "client verdict on $archive: expected $pattern, got: $(grep -E 'verdict|NO PASSWORD' <<< "$out" | sed 's/^ *//')"; fi
    done; }

# The login the client gave to an archive it created.
first_login() { "$OXZED" list "$D/$1" | sed -n 's/^  password · \([^ ]*\).*/\1/p' | head -1; }

VALID="The encrypted container is checked and valid"

# --- the cases --------------------------------------------------------------
# An archive of oxzed, as `create` makes it by default: AES-128, PKCS#12 SHA-256.
case_oxzed-create() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt" "$HOST/in/big.bin" "$HOST/in/c.txt"
    expect a.txt big.bin c.txt
    client_shows a.zed - "$P1" "$VALID" "AES-CBC-CTS - 128 bits" "Not available"
    client_reads a.zed - "$P1"
}
case_oxzed-create-aes256() {
    ox "create --key-size 256" "$P1\n" create -q -o "$D/a.zed" -l tester --key-size 256 --password-stdin "$HOST/in/a.txt" "$HOST/in/big.bin" "$HOST/in/c.txt"
    expect a.txt big.bin c.txt
    client_shows a.zed - "$P1" "$VALID" "AES-CBC-CTS - 256 bits"
    client_reads a.zed - "$P1"
}
case_oxzed-create-pbkdf2() {
    ox "create --kdf pbkdf2-sha512 --key-size 256" "$P1\n" create -q -o "$D/a.zed" -l tester --kdf pbkdf2-sha512 --key-size 256 --password-stdin "$HOST/in/a.txt" "$HOST/in/c.txt"
    expect a.txt c.txt
    client_shows a.zed - "$P1" "$VALID"
    client_reads a.zed - "$P1"
}
case_oxzed-add() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt"
    ox "add" "$P1\n" add "$D/a.zed" --password-stdin "$HOST/in/d.bin" "$HOST/in/e.txt"
    expect a.txt d.bin e.txt
    client_shows a.zed - "$P1" "$VALID"
    client_reads a.zed - "$P1"
}
case_oxzed-rm() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt" "$HOST/in/c.txt" "$HOST/in/d.bin"
    ox "rm" "$P1\n" rm "$D/a.zed" c.txt --password-stdin
    expect a.txt d.bin
    client_shows a.zed - "$P1" "$VALID"
    client_reads a.zed - "$P1"
}
case_oxzed-add-user() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt" "$HOST/in/d.bin"
    ox "add-user" "$P1\n$PB\n" add-user "$D/a.zed" bob --password-stdin
    expect a.txt d.bin
    client_reads a.zed bob "$PB"
    client_reads a.zed tester "$P1"
    client_refuses "refuses tester's password for bob" "This password is incorrect" zed-add.sh a.zed bob "$P1"
}
case_oxzed-passwd() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt"
    ox "passwd" "$P1\n$P2\n" passwd "$D/a.zed" --password-stdin
    expect a.txt
    client_reads a.zed - "$P2"
    client_refuses "refuses the old password" "This password is incorrect" zed-add.sh a.zed - "$P1"
}
case_oxzed-rm-user() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt"
    ox "add-user" "$P1\n$PB\n" add-user "$D/a.zed" bob --password-stdin
    ox "rm-user" "$P1\n" rm-user "$D/a.zed" bob -l tester --password-stdin
    expect a.txt
    client_refuses "no longer knows bob" "This user name is not valid" zed-add.sh a.zed bob "$PB"
    client_reads a.zed tester "$P1"
}

# An archive of the client, which every client-* case starts from.
client_archive() {
    in_container test ! -e "$B/b.zed" || return 0
    if "$TOOLS/zed-create.sh" "$B/b.zed" refuser "$ZED_PASSWORD" "$@" >> "$LOG" 2>&1; then step "client create"; pull b.zed
    else fail "client create (see $LOG)"; fi
}
case_client-create() {
    client_archive "$BOX/in/a.txt" "$BOX/in/big.bin" "$BOX/in/c.txt"
    expect a.txt big.bin c.txt
    ox_reads b.zed - "$ZED_PASSWORD"
    ox_accepts "lists it" "" list "$D/b.zed"
}
case_client-add() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt"
    client "add to an archive of oxzed" zed-add.sh a.zed - "$P1" "$BOX/in/d.bin" "$BOX/in/e.txt"
    expect a.txt d.bin e.txt
    ox_reads a.zed - "$P1"
    client_archive "$BOX/in/a.txt"
    client "add to its own archive" zed-add.sh b.zed - "$ZED_PASSWORD" "$BOX/in/c.txt"
    expect a.txt c.txt
    ox_reads b.zed - "$ZED_PASSWORD"
}
case_client-rm() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt" "$HOST/in/c.txt" "$HOST/in/d.bin"
    client "rm in an archive of oxzed" zed-rm.sh a.zed - "$P1" c.txt
    expect a.txt d.bin
    ox_reads a.zed - "$P1"
}
case_client-add-user() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt"
    client "add-user in an archive of oxzed" zed-add-user.sh a.zed - "$P1" bob "$PB"
    expect a.txt
    ox_reads a.zed bob "$PB"
    ox_reads a.zed tester "$P1"
    ox_refuses "refuses tester's password for bob" "wrong password" "$P1\n" extract "$D/a.zed" -l bob --dry-run --password-stdin
}
case_client-passwd() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt"
    client "passwd in an archive of oxzed" zed-passwd.sh a.zed tester "$P1" "$P2"
    expect a.txt
    ox_reads a.zed - "$P2"
    ox_refuses "refuses the old password" "wrong password" "$P1\n" extract "$D/a.zed" --dry-run --password-stdin
}
case_client-rm-user() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt"
    ox "add-user" "$P1\n$PB\n" add-user "$D/a.zed" bob --password-stdin
    client "rm-user in an archive of oxzed" zed-rm-user.sh a.zed tester "$P1" bob
    expect a.txt
    ox_reads a.zed - "$P1"
    ox_refuses "no longer knows bob" "no access entry" "$PB\n" extract "$D/a.zed" -l bob --dry-run --password-stdin
}
# The free edition encrypts with 128 bits. It reads an AES-256 archive and
# adds files to it, but takes it for the work of another edition and does not
# change its accesses.
case_client-access-aes256() {
    ox "create --key-size 256" "$P1\n" create -q -o "$D/a.zed" -l tester --key-size 256 --password-stdin "$HOST/in/a.txt"
    client_refuses "does not change the accesses of an AES-256 archive" "limited edition" zed-add-user.sh a.zed - "$P1" bob "$PB"
    client "still adds a file to it" zed-add.sh a.zed - "$P1" "$BOX/in/e.txt"
    expect a.txt e.txt
    ox_reads a.zed - "$P1"
}
# What someone who holds no password can do to an archive, four ways. Each
# case starts from the same archive, with two accesses so that every editing
# command has something to do.
tampered_archive() {
    ox "create" "$P1\n" create -q -o "$D/a.zed" -l tester --password-stdin "$HOST/in/a.txt" "$HOST/in/d.bin"
    ox "add-user bob" "$P1\n$PB\n" add-user "$D/a.zed" bob --password-stdin
    if "$TAMPER" "$D/a.zed" "$@" >> "$LOG" 2>&1; then step "tamper $*"
    else fail "tamper $* (see $LOG; cargo build --release --example tamper, or set TAMPER)"; fi
    cp "$D/a.zed" "$D/tampered.zed"
}
# The five commands that write an archive: each must refuse this one, saying
# <pattern>, and leave the file as it was.
ox_edits_refused() { local pattern=$1 name input
    while IFS='|' read -r name input args; do
        local out r; out=$(printf '%b' "$input" | "$OXZED" $args 2>&1); r=$?
        printf '%s\n' "$out" >> "$LOG"
        if [ $r -eq 0 ]; then fail "oxzed $name went through"
        elif ! grep -q "$pattern" <<< "$out"; then fail "oxzed $name: expected a refusal saying '$pattern' (see $LOG)"
        elif ! cmp -s "$D/a.zed" "$D/tampered.zed"; then fail "oxzed $name refused, but changed the file"
        else ok "oxzed $name refuses, file untouched"; fi
        cp "$D/tampered.zed" "$D/a.zed"
    done <<EOF
add|$P1\n|add $D/a.zed -l tester --password-stdin $HOST/in/e.txt
rm|$P1\n|rm $D/a.zed a.txt -l tester --password-stdin
add-user|$P1\n$P2\n|add-user $D/a.zed carol -l tester --password-stdin
passwd|$P1\n$P2\n|passwd $D/a.zed -l tester --password-stdin
rm-user|$P1\n|rm-user $D/a.zed bob -l tester --password-stdin
EOF
}
# The client warns, and asked to open the archive all the same, opens it
# read-only: the add is attempted, and nothing is written.
client_warns_and_adds_nothing() {
    client_verdict a.zed "$P1" "ALTERATION WARNING"
    ZED_ALTERED=open client_refuses "opens it read-only and adds nothing" "read-only" zed-add.sh a.zed tester "$P1" "$BOX/in/e.txt"
    "${ENGINE_CMD[@]}" cp "$CONTAINER:$B/a.zed" "$D/after-client.zed"
    if cmp -s "$D/after-client.zed" "$D/tampered.zed"; then ok "client left the archive as it was"
    else fail "client changed the archive"; fi
}
# The client refuses the archive before it asks for a password.
client_refuses_to_open() {
    client_verdict a.zed "$P1" "NO PASSWORD DIALOG" "Invalid or unsupported encrypted data"
}
ox_extract_warns() { local pattern=$1 out
    out=$(printf '%s\n' "$P1" | "$OXZED" extract "$D/a.zed" -l tester --dry-run --password-stdin 2>&1); printf '%s\n' "$out" >> "$LOG"
    if grep -q "warning: .*$pattern" <<< "$out"; then ok "oxzed extract warns: $pattern"; else fail "oxzed extract does not warn (see $LOG)"; fi
}

# One bit of the last byte of the file.
case_altered() {
    tampered_archive byte -1
    client_warns_and_adds_nothing
    ox_extract_warns "modified after it was last sealed"
    ox_edits_refused "modified after it was last sealed"
}
# One bit of the seal stream, after the payload its header declares.
case_altered-seal-filler() {
    tampered_archive seal-filler
    client_warns_and_adds_nothing
    ox_extract_warns "does not match the root digest"
    ox_edits_refused "modified after it was last sealed"
}
# The seal key taken out of _ctlfile: nothing is left to check the seals with.
case_altered-no-seal-key() {
    tampered_archive seal-key
    client_refuses_to_open
    ox_refuses "extract refuses it" "has no seal key" "$P1\n" extract "$D/a.zed" -l tester --dry-run --password-stdin
    ox_accepts "extract --allow-unsealed reads it" "$P1\n" extract "$D/a.zed" -l tester --dry-run --allow-unsealed --password-stdin
    ox_edits_refused "cannot be modified"
}
# The salt taken out of every access.
case_altered-access-field() {
    tampered_archive access-field
    client_refuses_to_open
    ox_refuses "list refuses it" "an access has no pbe_salt" "" list "$D/a.zed"
    ox_edits_refused "an access has no pbe_salt"
}
# One archive, AES-256 and SHA-256, that goes back and forth.
case_alternate() {
    ox "create --key-size 256" "$P1\n" create -q -o "$D/a.zed" -l tester --key-size 256 --password-stdin "$HOST/in/a.txt" "$HOST/in/big.bin"
    client "adds c.txt" zed-add.sh a.zed - "$P1" "$BOX/in/c.txt"
    expect a.txt big.bin c.txt;        ox_reads a.zed - "$P1"
    ox "add d.bin" "$P1\n" add "$D/a.zed" --password-stdin "$HOST/in/d.bin"
    client "removes a.txt" zed-rm.sh a.zed - "$P1" a.txt
    expect big.bin c.txt d.bin;        ox_reads a.zed - "$P1"
    ox "add-user bob" "$P1\n$PB\n" add-user "$D/a.zed" bob --password-stdin
    client "adds e.txt as bob" zed-add.sh a.zed bob "$PB" "$BOX/in/e.txt"
    expect big.bin c.txt d.bin e.txt;  ox_reads a.zed bob "$PB"; ox_reads a.zed tester "$P1"
    ox "passwd tester" "$P1\n$P2\n" passwd "$D/a.zed" -l tester --password-stdin
    ox "rm c.txt" "$P2\n" rm "$D/a.zed" c.txt -l tester --password-stdin
    client "adds f.txt as tester" zed-add.sh a.zed tester "$P2" "$BOX/in/f.txt"
    ox "rm-user bob" "$P2\n" rm-user "$D/a.zed" bob -l tester --password-stdin
    expect big.bin d.bin e.txt f.txt;  ox_reads a.zed - "$P2"
    client_shows a.zed - "$P2" "$VALID" "AES-CBC-CTS - 256 bits"
    client_reads a.zed - "$P2"
}

# --- the run ----------------------------------------------------------------
[ $# -gt 0 ] && SELECTED="$*" || SELECTED=$CASES
CASES_RUN=0
for CASE in $SELECTED; do
    if ! declare -F "case_$CASE" > /dev/null; then echo "unknown case: $CASE (--list shows them)" >&2; FAILED=$((FAILED + 1)); continue; fi
    D=$HOST/$CASE; B=$BOX/$CASE; LOG=$D/log.txt
    mkdir -p "$D"; in_container mkdir -p "$B"; : > "$LOG"
    echo; echo "== $CASE"; CASES_RUN=$((CASES_RUN + 1))
    before=$FAILED
    "case_$CASE"
    [ $FAILED -eq $before ] && echo "   -> passed" || echo "   -> FAILED, log: $LOG"
done
in_container pkill -x zed_free 2>/dev/null || true

echo
echo "$CASES_RUN cases: $STEPS steps done, $CHECKS checks passed, $FAILED failures. Logs and archives: $HOST"
exit $FAILED
