#!/bin/sh
# Sign a macOS lptr file and send it to the notary service.
#
# Usage:
#   sign-macos.sh keychain <keychain>
#   sign-macos.sh sign <keychain> <file>
#   sign-macos.sh notarize <work folder> <file>
#   sign-macos.sh check <file> <starts>
#
# "keychain" makes the temporary keychain <keychain> and imports the
# certificate. It reads the variables MACOS_CERTIFICATE_P12 (the base64
# text of the .p12 file) and MACOS_CERTIFICATE_PASSWORD. The keychain
# password is random, and no step keeps it. The .p12 file goes beside
# the keychain, and the command removes it after the import.
#
# "sign" finds the one identity "Developer ID Application" in <keychain>.
# It gives <file> the mode 755. It signs <file> with the hardened runtime
# and a secure timestamp, and it replaces an earlier signature. It gives
# no entitlement.
#
# "notarize" writes the notary key into <work folder>/notary-key.p8. It
# makes a ZIP archive of the folder of <file> and sends it to the notary
# service. It waits for the result and writes the log of the service to
# <work folder>/notary-log.json. It reads the variables NOTARY_KEY_P8,
# NOTARY_KEY_ID, and NOTARY_ISSUER_ID. The status of the log must be
# Accepted.
#
# "check" checks the signature of <file>. A file with an entitlement
# fails the check. The entitlement read without the colon is recorded, and
# it does not fail the check. When <starts> is true, it also
# starts the file with --version. The answer of spctl is recorded, and it
# does not fail the check.
#
# A missing variable stops the command with its name. No command prints
# the value of a variable that it reads. The tools come from PATH, so a
# test can put stand-ins in front.
#
# Exit codes:
#   0  the command passed
#   1  a check failed, a tool failed, or a variable is missing
#   2  a usage error
set -u

usage() {
    echo "usage: sign-macos.sh keychain <keychain> | sign <keychain> <file> | notarize <work folder> <file> | check <file> <starts>" >&2
    exit 2
}

fail() {
    printf 'sign-macos: %s\n' "$1" >&2
    exit 1
}

# Stop when a named variable is unset or empty. Print the name only.
need_vars() {
    for name in "$@"; do
        eval "value=\${$name:-}"
        if [ -z "$value" ]; then
            fail "the secret $name is missing or empty"
        fi
    done
    value=
}

# Print the hash of the one identity "Developer ID Application" of the
# keychain $1. A line of find-identity names one identity. It holds a
# number, a hash of 40 hex digits, and the name in double quotes.
identity_of() {
    if ! list=$(security find-identity -v -p codesigning "$1"); then
        fail "security find-identity failed for the keychain"
    fi
    hashes=$(printf '%s\n' "$list" |
        sed -n -E 's/^[[:space:]]*[0-9]+\)[[:space:]]+([0-9A-F]{40})[[:space:]]+"Developer ID Application: .*"$/\1/p' |
        LC_ALL=C sort -u)
    count=$(printf '%s' "$hashes" | grep -c '^')
    if [ "$count" -ne 1 ]; then
        fail "the keychain holds $count identities \"Developer ID Application\", not 1"
    fi
    printf '%s\n' "$hashes"
}

do_keychain() {
    [ "$#" -eq 1 ] || usage
    keychain=$1
    need_vars MACOS_CERTIFICATE_P12 MACOS_CERTIFICATE_PASSWORD
    umask 077
    p12=$(dirname "$keychain")/certificate.p12
    if ! password=$(od -A n -t x1 -N 24 /dev/urandom | tr -d ' \n') || [ "${#password}" -ne 48 ]; then
        fail "cannot make a keychain password"
    fi
    security create-keychain -p "$password" "$keychain" || fail "security create-keychain failed"
    security set-keychain-settings -lut 21600 "$keychain" || fail "security set-keychain-settings failed"
    security list-keychain -d user -s "$keychain" || fail "security list-keychain failed"
    security unlock-keychain -p "$password" "$keychain" || fail "security unlock-keychain failed"
    if ! printf '%s' "$MACOS_CERTIFICATE_P12" | base64 -d >"$p12"; then
        rm -f -- "$p12"
        fail "base64 cannot decode the secret MACOS_CERTIFICATE_P12"
    fi
    if ! security import "$p12" -k "$keychain" -P "$MACOS_CERTIFICATE_PASSWORD" -T /usr/bin/codesign; then
        rm -f -- "$p12"
        fail "security import failed"
    fi
    rm -f -- "$p12"
    security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null ||
        fail "security set-key-partition-list failed"
    password=
    identity_of "$keychain" >/dev/null
    echo "the keychain holds one identity Developer ID Application"
}

do_sign() {
    [ "$#" -eq 2 ] || usage
    hash=$(identity_of "$1") || exit 1
    # The file is executable before the signature and the ZIP archive.
    chmod 755 "$2" || fail "cannot make $2 executable"
    # Without --force, codesign does not replace an earlier signature.
    codesign --force --timestamp --options=runtime -s "$hash" -v "$2" || fail "codesign failed for $2"
}

# Print the one submission ID of the notarytool output in the file $1.
# The ID has the form of a UUID. Two different IDs, or none, fail.
submission_of() {
    ids=$(grep -o -E '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}' "$1" |
        LC_ALL=C sort -u)
    count=$(printf '%s' "$ids" | grep -c '^')
    if [ "$count" -ne 1 ]; then
        fail "the output of notarytool submit holds $count submission IDs, not 1"
    fi
    printf '%s\n' "$ids"
}

# Print the value of the one key "status" of the JSON file $1. A second
# key "status", or none, fails.
status_of() {
    count=$(grep -o -E '"status"[[:space:]]*:' "$1" | grep -c '^')
    if [ "$count" -ne 1 ]; then
        fail "the notary log holds $count keys \"status\", not 1"
    fi
    tr '\n' ' ' <"$1" | sed -n -E 's/.*"status"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p'
}

do_notarize() {
    [ "$#" -eq 2 ] || usage
    work=$1
    file=$2
    need_vars NOTARY_KEY_P8 NOTARY_KEY_ID NOTARY_ISSUER_ID
    umask 077
    key=$work/notary-key.p8
    zip=$work/lptr.zip
    printf '%s\n' "$NOTARY_KEY_P8" >"$key" || fail "cannot write the notary key file"
    ditto -c -k --keepParent "$(dirname "$file")" "$zip" || fail "ditto failed"
    echo "xcrun notarytool submit $zip --wait"
    xcrun notarytool submit "$zip" --key "$key" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID" \
        --wait >"$work/notary-submit.txt"
    submit_status=$?
    cat "$work/notary-submit.txt"
    id=$(submission_of "$work/notary-submit.txt") || exit 1
    echo "xcrun notarytool log $id"
    xcrun notarytool log "$id" --key "$key" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID" \
        "$work/notary-log.json" || fail "notarytool log failed for the submission $id"
    cat "$work/notary-log.json"
    echo
    status=$(status_of "$work/notary-log.json") || exit 1
    if [ "$submit_status" -ne 0 ]; then
        fail "notarytool submit exited $submit_status; the notary log status is '$status'"
    fi
    if [ "$status" != Accepted ]; then
        fail "the notary log status is '$status', not 'Accepted'"
    fi
    echo "notarytool: the submission $id is Accepted"
}

do_check() {
    [ "$#" -eq 2 ] || usage
    file=$1
    case $2 in
        true | false) ;;
        *) usage ;;
    esac
    codesign -vvv --deep --strict "$file" || fail "codesign -vvv --deep --strict failed for $file"
    # codesign -d writes its lines to the error stream.
    info=$(codesign -dvv "$file" 2>&1) || fail "codesign -dvv failed for $file"
    printf '%s\n' "$info"
    if ! printf '%s\n' "$info" | grep -q '^Timestamp'; then
        fail "$file has no secure timestamp: codesign -dvv shows no Timestamp line"
    fi
    if printf '%s\n' "$info" | grep -q '^Signed Time'; then
        fail "$file has a timestamp that is not secure: codesign -dvv shows Signed Time"
    fi
    if ! printf '%s\n' "$info" | grep -q '^Authority=Developer ID Application: '; then
        fail "$file has no authority Developer ID Application"
    fi
    # The flags of the CodeDirectory line name the hardened runtime.
    if ! printf '%s\n' "$info" | grep -E -q '^CodeDirectory .*flags=[^ ]*[(,]runtime[),]'; then
        fail "$file has no hardened runtime: codesign -dvv shows no runtime flag"
    fi
    # The entitlement read writes nothing for a file with no entitlement
    # data. The word "end" marks a read that passed. The shell drops a NUL
    # byte, so an output of NUL bytes only stays unseen.
    if ! entitlements=$(codesign -d --entitlements :- "$file" && echo end); then
        fail "codesign -d --entitlements failed for $file"
    fi
    if [ "$entitlements" != end ]; then
        printf '%s\n' "${entitlements%end}"
        fail "$file has entitlements: codesign -d --entitlements :- wrote output"
    fi
    echo "$file has no entitlement"
    # Record the entitlement read without the colon: its exit and its byte count.
    # The exit line comes first: wc prints its count after codesign ends.
    # The record fails no check.
    xml_read=$( { { codesign -d --entitlements - --xml "$file"; echo "$?" >&3; } | wc -c; } 3>&1)
    printf 'codesign -d --entitlements - --xml exit %s, %s bytes on stdout (recorded; it does not fail the check)\n' \
        "${xml_read%%[!0-9]*}" "$(printf '%s\n' "$xml_read" | sed -n -e '2s/[^0-9]//g' -e 2p)"
    spctl -vvv --assess --type exec "$file"
    echo "spctl exit $? (recorded; it does not fail the check)"
    if [ "$2" = true ]; then
        chmod 755 "$file" || fail "cannot make $file executable"
        "$file" --version || fail "$file --version failed"
    else
        echo "this runner cannot start $file; no start"
    fi
}

[ "$#" -ge 1 ] || usage
command=$1
shift
case $command in
    keychain) do_keychain "$@" ;;
    sign) do_sign "$@" ;;
    notarize) do_notarize "$@" ;;
    check) do_check "$@" ;;
    *) usage ;;
esac
