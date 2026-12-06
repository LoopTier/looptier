#!/bin/sh
# Test sign-macos.sh, the script of the job sign-macos.
#
# Usage: test-sign-macos.sh
#
# Each test prints one line: "pass <test>" or "FAIL <test>: <cause>". The
# last line gives the counts.
#
# Stand-ins of security, codesign, ditto, xcrun, and spctl come first on
# PATH. Their answers are texts that the tests write. They are not
# recorded tool output: no macOS host ran for this test. Each stand-in
# adds one line with its arguments to a call file. The secret values are
# test texts. No test reads a variable of the caller.
#
# Exit codes:
#   0  no test failed
#   1  one test or more failed
#   2  a usage error, or the script cannot make its temporary folder
set -u

if [ "$#" -ne 0 ]; then
    echo "usage: test-sign-macos.sh" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
script=$here/sign-macos.sh
if ! work=$(mktemp -d "${TMPDIR:-/tmp}/sign-test.XXXXXX"); then
    echo "test-sign-macos: cannot make a temporary folder" >&2
    exit 2
fi
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# The test texts of the five secrets, and the hash of the test identity.
p12_text=TEST-P12-CONTENT
p12_base64=VEVTVC1QMTItQ09OVEVOVA==
password_text=TEST-P12-PASSWORD
key_text=TEST-NOTARY-KEY
key_id_text=TESTKEYID9
issuer_text=TEST-ISSUER-TEXT
hash=0123456789ABCDEF0123456789ABCDEF01234567
submission=1b2c3d4e-0000-4a5b-8c9d-0123456789ab

# Write the stand-ins into $dir/bin. Each one adds "<name> <arguments>"
# to $dir/calls. The files of $dir/state select the answers.
write_stand_ins() {
    mkdir "$dir/bin" "$dir/state" "$dir/work" "$dir/signed" || return 1
    for tool in security codesign ditto xcrun spctl; do
        cat >"$dir/bin/$tool" <<EOF
#!/bin/sh
state='$dir/state'
printf '%s\n' "$tool \$*" >>'$dir/calls'
EOF
    done
    cat >>"$dir/bin/security" <<'EOF'
case $1 in
    create-keychain) : >"$4" ;;
    import)
        cp "$2" "$state/imported" && ls -l "$2" | cut -c 1-10 >"$state/imported-mode"
        exit "$(cat "$state/import-exit" 2>/dev/null || echo 0)"
        ;;
    find-identity) cat "$state/identities" ;;
esac
EOF
    # Each display call of codesign writes "Executable=<path>" to stderr.
    # With -dvv, it writes one "Authority=" line for each certificate of
    # the chain. The public source of codesign gives both forms.
    cat >>"$dir/bin/codesign" <<'EOF'
case $1 in
    --force | --timestamp)
        for last in "$@"; do :; done
        ls -l "$last" | cut -c 1-10 >"$state/sign-mode"
        ;;
    -vvv) exit "$(cat "$state/verify-exit" 2>/dev/null || echo 0)" ;;
    -dvv) cat "$state/info" >&2 ;;
    -d)
        for last in "$@"; do :; done
        echo "Executable=$last" >&2
        if [ "$3" = - ] && [ "$4" = --xml ]; then
            cat "$state/xml-entitlements" 2>/dev/null
            exit "$(cat "$state/xml-exit" 2>/dev/null || echo 0)"
        fi
        cat "$state/entitlements" 2>/dev/null
        ;;
esac
exit 0
EOF
    cat >>"$dir/bin/ditto" <<'EOF'
for last in "$@"; do :; done
: >"$last"
EOF
    cat >>"$dir/bin/xcrun" <<'EOF'
case $2 in
    submit)
        for key in "$@"; do
            if [ "$prev" = --key ]; then
                cp "$key" "$state/key-seen" && ls -l "$key" | cut -c 1-10 >"$state/key-mode"
            fi
            prev=$key
        done
        cat "$state/submit"
        exit "$(cat "$state/submit-exit" 2>/dev/null || echo 0)"
        ;;
    log)
        for last in "$@"; do :; done
        cp "$state/log" "$last"
        ;;
esac
EOF
    cat >>"$dir/bin/spctl" <<'EOF'
echo "spctl stand-in answer"
exit "$(cat "$state/spctl-exit" 2>/dev/null || echo 0)"
EOF
    chmod 755 "$dir/bin"/*
    printf '  1) %s "Developer ID Application: Test Name (TEAMID1234)"\n     1 valid identities found\n' \
        "$hash" >"$dir/state/identities"
    printf 'Conducting a test submission\n  id: %s\nProcessing complete\n  status: Accepted\n' \
        "$submission" >"$dir/state/submit"
    printf '{\n  "jobId": "%s",\n  "status": "Accepted",\n  "statusSummary": "Ready",\n  "issues": null\n}\n' \
        "$submission" >"$dir/state/log"
    printf '%s\n' "Executable=$dir/signed/lptr" "Authority=Developer ID Application: Test Name (TEAMID1234)" \
        "Authority=Developer ID Certification Authority" "Authority=Apple Root CA" \
        "Timestamp=Dec 5, 2026 at 10:00:00" "CodeDirectory v=20500 size=100 flags=0x10000(runtime) hashes=1+2" \
        >"$dir/state/info"
    printf '#!/bin/sh\necho "lptr 0.1.0+0123456789"\n' >"$dir/signed/lptr"
}

# Run sign-macos.sh with the stand-ins and the variables given as
# arguments before the script arguments. Keep its exit status in
# $status, and its output in $dir/out and $dir/err.
sign() {
    env -i PATH="$dir/bin:/usr/bin:/bin" LC_ALL=C "$@" >"$dir/out" 2>"$dir/err"
    status=$?
}

# Compare $status with the expected value. On a difference, keep the
# cause in $why and return 1.
want() {
    if [ "$status" -ne "$1" ]; then
        why="$2: exit $status, not $1: $(head -c 300 "$dir/err" | tr '\n' ' ')"
        return 1
    fi
}

has_err() {
    if ! grep -F -q -e "$1" "$dir/err"; then
        why="stderr has no \"$1\": $(head -c 300 "$dir/err" | tr '\n' ' ')"
        return 1
    fi
}

# No output of the script holds a secret text. The cause names the text
# only by its role.
no_secret_output() {
    for text in "$p12_text" "$p12_base64" "$password_text" "$key_text" "$key_id_text" "$issuer_text"; do
        if grep -F -q -e "$text" "$dir/out" "$dir/err"; then
            why="$1: the output holds a secret text"
            return 1
        fi
    done
}

# The call file holds exactly the lines of $1, one call each.
same_calls() {
    got=$(sed -e "s|$dir|<dir>|g" -e 's/-p [0-9a-f]\{48\} /-p <password> /' \
        -e 's/-k [0-9a-f]\{48\} /-k <password> /' "$dir/calls" 2>/dev/null)
    if [ "$got" != "$1" ]; then
        why="$2: the calls are: $(printf '%s' "$got" | tr '\n' ';')"
        return 1
    fi
}

keychain_env() {
    sign MACOS_CERTIFICATE_P12="$p12_base64" MACOS_CERTIFICATE_PASSWORD="$password_text" "$@"
}

notary_env() {
    sign NOTARY_KEY_P8="$key_text" NOTARY_KEY_ID="$key_id_text" NOTARY_ISSUER_ID="$issuer_text" "$@"
}

the_keychain_gets_the_certificate_and_loses_the_file() {
    write_stand_ins || return 1
    keychain_env "$script" keychain "$dir/work/sign.keychain"
    want 0 "the keychain" || return 1
    if [ ! -f "$dir/work/sign.keychain" ]; then
        why="the stand-in made no keychain file at the named path"
        return 1
    fi
    same_calls "security create-keychain -p <password> <dir>/work/sign.keychain
security set-keychain-settings -lut 21600 <dir>/work/sign.keychain
security list-keychain -d user -s <dir>/work/sign.keychain
security unlock-keychain -p <password> <dir>/work/sign.keychain
security import <dir>/work/certificate.p12 -k <dir>/work/sign.keychain -P $password_text -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k <password> <dir>/work/sign.keychain
security find-identity -v -p codesigning <dir>/work/sign.keychain" "the keychain" || return 1
    passwords=$(sed -n -e 's/^security create-keychain -p \([^ ]*\) .*/\1/p' \
        -e 's/^security unlock-keychain -p \([^ ]*\) .*/\1/p' \
        -e 's/^security set-key-partition-list .* -k \([^ ]*\) .*/\1/p' "$dir/calls" | sort -u | grep -c '^')
    if [ "$passwords" -ne 1 ]; then
        why="the three keychain calls use $passwords passwords, not 1"
        return 1
    fi
    if [ "$(cat "$dir/state/imported")" != "$p12_text" ]; then
        why="the imported file is not the decoded secret"
        return 1
    fi
    if [ "$(cat "$dir/state/imported-mode")" != "-rw-------" ]; then
        why="the .p12 file had the mode $(cat "$dir/state/imported-mode"), not -rw-------"
        return 1
    fi
    if [ -e "$dir/work/certificate.p12" ]; then
        why="the .p12 file stays after the import"
        return 1
    fi
    no_secret_output "the keychain"
}

a_missing_certificate_secret_stops_the_keychain() {
    write_stand_ins || return 1
    sign MACOS_CERTIFICATE_P12="$p12_base64" "$script" keychain "$dir/work/sign.keychain"
    want 1 "no password" || return 1
    has_err "the secret MACOS_CERTIFICATE_PASSWORD is missing or empty" || return 1
    same_calls "" "no password" || return 1
    no_secret_output "no password" || return 1
    sign MACOS_CERTIFICATE_P12= MACOS_CERTIFICATE_PASSWORD="$password_text" "$script" keychain "$dir/work/sign.keychain"
    want 1 "an empty certificate" || return 1
    has_err "the secret MACOS_CERTIFICATE_P12 is missing or empty" || return 1
    same_calls "" "an empty certificate" || return 1
    no_secret_output "an empty certificate"
}

a_failed_import_removes_the_certificate_file() {
    write_stand_ins || return 1
    echo 1 >"$dir/state/import-exit"
    keychain_env "$script" keychain "$dir/work/sign.keychain"
    want 1 "a failed import" || return 1
    has_err "security import failed" || return 1
    if [ "$(cat "$dir/state/imported")" != "$p12_text" ]; then
        why="the import did not get the decoded secret"
        return 1
    fi
    if [ -e "$dir/work/certificate.p12" ]; then
        why="the .p12 file stays after a failed import"
        return 1
    fi
    if grep -q 'set-key-partition-list' "$dir/calls"; then
        why="the keychain command went on after a failed import"
        return 1
    fi
    no_secret_output "a failed import"
}

the_signature_uses_the_one_identity_and_no_entitlement() {
    write_stand_ins || return 1
    printf '  2) %s "Developer ID Installer: Test Name (TEAMID1234)"\n' \
        FEDCBA9876543210FEDCBA9876543210FEDCBA98 >>"$dir/state/identities"
    chmod 600 "$dir/signed/lptr" || return 1
    sign "$script" sign "$dir/work/sign.keychain" "$dir/signed/lptr"
    want 0 "sign" || return 1
    same_calls "security find-identity -v -p codesigning <dir>/work/sign.keychain
codesign --force --timestamp --options=runtime -s $hash -v <dir>/signed/lptr" "sign" || return 1
    if [ "$(cat "$dir/state/sign-mode")" != "-rwxr-xr-x" ]; then
        why="the file had the mode $(cat "$dir/state/sign-mode") at the signature, not -rwxr-xr-x"
        return 1
    fi
}

no_identity_or_two_identities_stop_the_signature() {
    write_stand_ins || return 1
    printf '     0 valid identities found\n' >"$dir/state/identities"
    sign "$script" sign "$dir/work/sign.keychain" "$dir/signed/lptr"
    want 1 "no identity" || return 1
    has_err 'the keychain holds 0 identities "Developer ID Application", not 1' || return 1
    printf '  %s) %s "Developer ID Application: Test Name (TEAMID1234)"\n' 1 "$hash" \
        2 FEDCBA9876543210FEDCBA9876543210FEDCBA98 >"$dir/state/identities"
    sign "$script" sign "$dir/work/sign.keychain" "$dir/signed/lptr"
    want 1 "two identities" || return 1
    has_err 'the keychain holds 2 identities "Developer ID Application", not 1' || return 1
    if grep -q '^codesign' "$dir/calls"; then
        why="codesign ran with no single identity"
        return 1
    fi
}

an_accepted_submission_passes_and_reads_its_log() {
    write_stand_ins || return 1
    notary_env "$script" notarize "$dir/work" "$dir/signed/lptr"
    want 0 "accepted" || return 1
    same_calls "ditto -c -k --keepParent <dir>/signed <dir>/work/lptr.zip
xcrun notarytool submit <dir>/work/lptr.zip --key <dir>/work/notary-key.p8 --key-id $key_id_text --issuer $issuer_text --wait
xcrun notarytool log $submission --key <dir>/work/notary-key.p8 --key-id $key_id_text --issuer $issuer_text <dir>/work/notary-log.json" \
        "accepted" || return 1
    if [ "$(cat "$dir/state/key-seen")" != "$key_text" ] || [ "$(cat "$dir/state/key-mode")" != "-rw-------" ]; then
        why="the key file did not hold the key with the mode -rw-------"
        return 1
    fi
    if ! grep -q -F "notarytool: the submission $submission is Accepted" "$dir/out" ||
        ! grep -q -F '"status": "Accepted"' "$dir/out"; then
        why="the output does not show the result and the log"
        return 1
    fi
    no_secret_output "accepted"
}

a_result_that_is_not_accepted_fails() {
    write_stand_ins || return 1
    sed 's/"Accepted"/"Invalid"/' "$dir/state/log" >"$dir/state/log.new" && mv "$dir/state/log.new" "$dir/state/log"
    notary_env "$script" notarize "$dir/work" "$dir/signed/lptr"
    want 1 "an invalid log" || return 1
    has_err "the notary log status is 'Invalid', not 'Accepted'" || return 1
    write_stand_ins_again || return 1
    echo 1 >"$dir/state/submit-exit"
    notary_env "$script" notarize "$dir/work" "$dir/signed/lptr"
    want 1 "a failed submit" || return 1
    has_err "notarytool submit exited 1; the notary log status is 'Accepted'" || return 1
    write_stand_ins_again || return 1
    printf '{"status": "Accepted", "issues": [{"status": "Invalid"}]}\n' >"$dir/state/log"
    notary_env "$script" notarize "$dir/work" "$dir/signed/lptr"
    want 1 "two status keys" || return 1
    has_err 'the notary log holds 2 keys "status", not 1' || return 1
    no_secret_output "not accepted"
}

# Make the stand-ins and their answers again in a new folder of the test.
write_stand_ins_again() {
    dir=$dir/again
    mkdir "$dir" && write_stand_ins
}

no_submission_id_or_two_ids_fail() {
    write_stand_ins || return 1
    printf 'Processing complete\n' >"$dir/state/submit"
    notary_env "$script" notarize "$dir/work" "$dir/signed/lptr"
    want 1 "no ID" || return 1
    has_err "the output of notarytool submit holds 0 submission IDs, not 1" || return 1
    printf '  id: %s\n  id: 2b2c3d4e-0000-4a5b-8c9d-0123456789ab\n' "$submission" >"$dir/state/submit"
    notary_env "$script" notarize "$dir/work" "$dir/signed/lptr"
    want 1 "two IDs" || return 1
    has_err "the output of notarytool submit holds 2 submission IDs, not 1" || return 1
    if grep -q 'notarytool log' "$dir/calls"; then
        why="notarytool log ran with no single submission ID"
        return 1
    fi
}

a_missing_notary_secret_stops_the_submission() {
    write_stand_ins || return 1
    sign NOTARY_KEY_P8="$key_text" NOTARY_KEY_ID="$key_id_text" "$script" notarize "$dir/work" "$dir/signed/lptr"
    want 1 "no issuer" || return 1
    has_err "the secret NOTARY_ISSUER_ID is missing or empty" || return 1
    same_calls "" "no issuer" || return 1
    if [ -e "$dir/work/notary-key.p8" ]; then
        why="the key file exists after a missing secret"
        return 1
    fi
    no_secret_output "no issuer"
}

the_check_reads_the_signature_and_records_spctl() {
    write_stand_ins || return 1
    echo 3 >"$dir/state/spctl-exit"
    sign "$script" check "$dir/signed/lptr" false
    want 0 "a file that the runner cannot start" || return 1
    same_calls "codesign -vvv --deep --strict <dir>/signed/lptr
codesign -dvv <dir>/signed/lptr
codesign -d --entitlements :- <dir>/signed/lptr
codesign -d --entitlements - --xml <dir>/signed/lptr
spctl -vvv --assess --type exec <dir>/signed/lptr" "no start" || return 1
    if ! grep -q -F 'spctl exit 3 (recorded; it does not fail the check)' "$dir/out" ||
        grep -q -F 'lptr 0.1.0' "$dir/out"; then
        why="the output does not record spctl, or the file started"
        return 1
    fi
    sign "$script" check "$dir/signed/lptr" true
    want 0 "a file that the runner starts" || return 1
    if ! grep -q -F 'lptr 0.1.0+0123456789' "$dir/out"; then
        why="the file did not start with --version"
        return 1
    fi
}

a_signature_with_no_secure_timestamp_or_runtime_fails() {
    write_stand_ins || return 1
    sed 's/^Timestamp=/Signed Time=/' "$dir/state/info" >"$dir/state/info.new" && mv "$dir/state/info.new" "$dir/state/info"
    sign "$script" check "$dir/signed/lptr" false
    want 1 "Signed Time" || return 1
    has_err "has no secure timestamp" || return 1
    write_stand_ins_again || return 1
    sed 's/flags=0x10000(runtime)/flags=0x0(none)/' "$dir/state/info" >"$dir/state/info.new" && mv "$dir/state/info.new" "$dir/state/info"
    sign "$script" check "$dir/signed/lptr" false
    want 1 "no runtime" || return 1
    has_err "has no hardened runtime" || return 1
    write_stand_ins_again || return 1
    echo 1 >"$dir/state/verify-exit"
    sign "$script" check "$dir/signed/lptr" false
    want 1 "a failed verification" || return 1
    has_err "codesign -vvv --deep --strict failed" || return 1
}

# The property list is a test text. It is not recorded tool output.
# The authority line is a test text. It is not recorded tool output.
a_signature_with_another_authority_fails() {
    write_stand_ins || return 1
    sed 's/^Authority=Developer ID Application: /Authority=Test Authority: /' "$dir/state/info" >"$dir/state/info.new" &&
        mv "$dir/state/info.new" "$dir/state/info" || return 1
    sign "$script" check "$dir/signed/lptr" true
    want 1 "another authority" || return 1
    has_err "has no authority Developer ID Application" || return 1
    if grep -q -F 'lptr 0.1.0' "$dir/out"; then
        why="the file started after a check that failed"
        return 1
    fi
}

a_signature_with_an_entitlement_fails() {
    write_stand_ins || return 1
    printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>' '<plist version="1.0">' '<dict>' \
        '<key>test.entitlement</key>' '<true/>' '</dict>' '</plist>' >"$dir/state/entitlements"
    sign "$script" check "$dir/signed/lptr" true
    want 1 "an entitlement" || return 1
    has_err "has entitlements: codesign -d --entitlements :- wrote output" || return 1
    if ! grep -q -F '<key>test.entitlement</key>' "$dir/out" || grep -q -F 'lptr 0.1.0' "$dir/out"; then
        why="the output does not show the entitlements, or the file started"
        return 1
    fi
    printf '\n' >"$dir/state/entitlements"
    sign "$script" check "$dir/signed/lptr" false
    want 1 "a line break only" || return 1
    has_err "has entitlements" || return 1
}

# The read without the colon is recorded with its exit and its byte count.
# A stand-in with 0 bytes and a stand-in that exits 1 both pass the check.
the_check_records_the_entitlement_read_without_the_colon() {
    write_stand_ins || return 1
    sign "$script" check "$dir/signed/lptr" false
    want 0 "0 bytes" || return 1
    if ! grep -q -x -F 'codesign -d --entitlements - --xml exit 0, 0 bytes on stdout (recorded; it does not fail the check)' "$dir/out"; then
        why="0 bytes: the output has no record line of the read: $(head -c 300 "$dir/out" | tr '\n' ' ')"
        return 1
    fi
    echo 1 >"$dir/state/xml-exit"
    printf 'abc\n' >"$dir/state/xml-entitlements"
    sign "$script" check "$dir/signed/lptr" false
    want 0 "a read that exits 1" || return 1
    if ! grep -q -x -F 'codesign -d --entitlements - --xml exit 1, 4 bytes on stdout (recorded; it does not fail the check)' "$dir/out" ||
        ! grep -q -F 'spctl exit 0 (recorded; it does not fail the check)' "$dir/out"; then
        why="a read that exits 1: the output has no record line of the read or of spctl: $(head -c 300 "$dir/out" | tr '\n' ' ')"
        return 1
    fi
}

sign_macos_usage_errors_exit_2() {
    write_stand_ins || return 1
    for args in "" "keychain" "sign one" "notarize one" "check one" "check one maybe" "other one two"; do
        # The word split of args gives the arguments of one call.
        # shellcheck disable=SC2086
        sign "$script" $args
        want 2 "the arguments '$args'" || return 1
    done
}

tests="
the_keychain_gets_the_certificate_and_loses_the_file
a_missing_certificate_secret_stops_the_keychain
a_failed_import_removes_the_certificate_file
the_signature_uses_the_one_identity_and_no_entitlement
no_identity_or_two_identities_stop_the_signature
an_accepted_submission_passes_and_reads_its_log
a_result_that_is_not_accepted_fails
no_submission_id_or_two_ids_fail
a_missing_notary_secret_stops_the_submission
the_check_reads_the_signature_and_records_spctl
a_signature_with_no_secure_timestamp_or_runtime_fails
a_signature_with_another_authority_fails
a_signature_with_an_entitlement_fails
the_check_records_the_entitlement_read_without_the_colon
sign_macos_usage_errors_exit_2
"

passed=0
failed=0
for test in $tests; do
    dir=$work/$test
    mkdir "$dir" || { printf 'test-sign-macos: cannot make %s\n' "$dir" >&2; exit 2; }
    why=
    if "$test"; then
        echo "pass $test"
        passed=$((passed + 1))
    else
        printf 'FAIL %s: %s\n' "$test" "${why:-no cause recorded}"
        failed=$((failed + 1))
    fi
done
echo "test-sign-macos: $passed passed, $failed failed"
if [ "$failed" -ne 0 ]; then
    exit 1
fi
