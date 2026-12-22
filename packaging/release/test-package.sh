#!/bin/sh
# Test package.sh, the script that makes the release files.
#
# Usage: test-package.sh
#
# Each test prints one line: "pass <test>" or "FAIL <test>: <cause>". The
# last line gives the counts. The tests need GNU tar, gzip, and sha256sum,
# as package.sh does. They run on Linux only.
#
# A stand-in lptr answers "completions bash", "completions zsh",
# "completions fish", and "man". It prints the recorded files
# testdata/lptr-completions-<shell>.txt and testdata/lptr-man.txt without
# their first line, which names the recorded program. At each start, it
# also writes its arguments and its start environment to a side file. It
# reads that environment from /proc, so the tests need Linux. The lptr
# file of each target is a short text, as package.sh only copies it.
#
# Exit codes:
#   0  no test failed
#   1  one test or more failed
#   2  a usage error, or the script cannot make its temporary folder
set -u

if [ "$#" -ne 0 ]; then
    echo "usage: test-package.sh" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=platforms.sh
. "$here/platforms.sh"
root=$(cd "$here/../.." && pwd)
testdata=$here/testdata
if ! work=$(mktemp -d "${TMPDIR:-/tmp}/package-test.XXXXXX"); then
    echo "test-package: cannot make a temporary folder" >&2
    exit 2
fi
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

targets="aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf"
# The platform names of the archives, and the four of the formula.
platforms="linux-aarch64 linux-armv7 linux-x86_64 macos-aarch64 macos-x86_64"
formula_platforms="linux-aarch64 linux-x86_64 macos-aarch64 macos-x86_64"
version=0.1.0-rc.1
# 2023-11-14 22:13:20 UTC.
time=1700000000

# Run one command. Keep its exit status in $status, and its output in
# $dir/out and $dir/err. The command never stops this script.
run() {
    "$@" >"$dir/out" 2>"$dir/err"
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

# Write the stand-in lptr $1. Its answer to "man" comes from the mode $2.
# "good" prints the page, and "empty-fish" prints no fish script.
# "man-fails" exits 3 for "man". It adds the line "start <arguments>" to
# the side files $dir/lptr-names and $dir/lptr-values. Then it adds the
# name of each variable of its start environment to lptr-names. It adds
# the whole entry of HOME, LC_ALL, and PATH to lptr-values. Both lists
# are in byte order.
# /proc/<pid>/environ holds the environment that the start gave, before
# the shell adds a variable. A NUL byte ends each entry of that file. So
# the split at the NUL byte keeps a line break of a value inside its
# entry. No part of another value reaches a side file.
write_lptr() {
    cat >"$1" <<EOF
#!/bin/sh
mode=$2
testdata='$testdata'
side='$dir/lptr'
EOF
    cat >>"$1" <<'EOF'
{
    printf 'start %s\n' "$*"
    cut -z -d= -f1 <"/proc/$$/environ" | tr '\000' '\n' | LC_ALL=C sort
} >>"$side-names"
{
    printf 'start %s\n' "$*"
    grep -z -E '^(HOME|LC_ALL|PATH)=' <"/proc/$$/environ" | tr '\000' '\n' | LC_ALL=C sort
} >>"$side-values"
case "$*" in
    "completions bash") sed 1d "$testdata/lptr-completions-bash.txt" ;;
    "completions zsh") sed 1d "$testdata/lptr-completions-zsh.txt" ;;
    "completions fish") [ "$mode" = empty-fish ] || sed 1d "$testdata/lptr-completions-fish.txt" ;;
    man)
        if [ "$mode" = man-fails ]; then
            echo "error: the page failed" >&2
            exit 3
        fi
        sed 1d "$testdata/lptr-man.txt"
        ;;
    *)
        echo "stand-in lptr: no answer for: $*" >&2
        exit 2
        ;;
esac
EOF
    chmod 755 "$1"
}

# Make the inputs in $dir. build/ gets one lptr file for each target, as
# a download gives it (mode 644). tree/ gets the files of the tree. $dir
# also gets the stand-in lptr.
make_inputs() {
    mkdir "$dir/build" "$dir/tree" "$dir/tree/packaging" "$dir/tree/packaging/homebrew" || return 1
    for target in $targets; do
        mkdir "$dir/build/lptr-$target" || return 1
        printf 'the lptr file of %s\n' "$target" >"$dir/build/lptr-$target/lptr" || return 1
        chmod 644 "$dir/build/lptr-$target/lptr" || return 1
    done
    for name in LICENSE-APACHE NOTICE THIRD-PARTY.md install.sh; do
        cp "$root/$name" "$dir/tree/$name" || return 1
    done
    cp "$root/packaging/homebrew/lptr.rb.in" "$dir/tree/packaging/homebrew/lptr.rb.in" || return 1
    write_lptr "$dir/lptr" good
}

# Run package.sh on the inputs of $dir into the folder $1.
package() {
    run "$here/package.sh" "$version" "$time" "$dir/build" "$dir/tree" "$1" "$dir/lptr"
}

# The output folder $1 and no temporary folder of package.sh are absent.
no_output() {
    if [ -e "$1" ]; then
        why="the output folder ${1##*/} exists after a failure"
        return 1
    fi
    for left in "$dir"/.package.*; do
        if [ -e "$left" ]; then
            why="the temporary folder ${left##*/} is left"
            return 1
        fi
    done
}

# The listing of each member of an archive: mode, owner/group, time, and
# name. tar shows 0/0 only when the archive holds no owner name.
listing() {
    TZ=UTC0 tar -tvzf "$1" | awk '{ print $1, $2, $4, $5, $6 }'
}

expected_listing() {
    folder=lptr-$version-$1
    cat <<EOF
drwxr-xr-x 0/0 2023-11-14 22:13 $folder/
-rw-r--r-- 0/0 2023-11-14 22:13 $folder/LICENSE-APACHE
-rw-r--r-- 0/0 2023-11-14 22:13 $folder/NOTICE
-rw-r--r-- 0/0 2023-11-14 22:13 $folder/THIRD-PARTY.md
drwxr-xr-x 0/0 2023-11-14 22:13 $folder/completions/
-rw-r--r-- 0/0 2023-11-14 22:13 $folder/completions/_lptr
-rw-r--r-- 0/0 2023-11-14 22:13 $folder/completions/lptr.bash
-rw-r--r-- 0/0 2023-11-14 22:13 $folder/completions/lptr.fish
-rwxr-xr-x 0/0 2023-11-14 22:13 $folder/lptr
-rw-r--r-- 0/0 2023-11-14 22:13 $folder/lptr.1
EOF
}

package_writes_the_release_files() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    package "$dir/out1"
    want 0 "package the release files" || return 1
    got=$(cd "$dir/out1" && find . | LC_ALL=C sort | tr '\n' ' ')
    expected=$( (printf '%s\n' . ./formula ./formula/lptr.rb ./release ./release/SHA256SUMS ./release/install.sh
        for platform in $platforms; do printf './release/lptr-%s-%s.tar.gz\n' "$version" "$platform"; done) |
        LC_ALL=C sort | tr '\n' ' ')
    if [ "$got" != "$expected" ]; then
        why="the output files are: $got; not: $expected"
        return 1
    fi
}

each_archive_has_the_members_modes_and_owner_of_the_layout() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    package "$dir/out1"
    want 0 "package the release files" || return 1
    for platform in $platforms; do
        archive=$dir/out1/release/lptr-$version-$platform.tar.gz
        if ! got=$(listing "$archive"); then
            why="tar cannot list $archive"
            return 1
        fi
        expected=$(expected_listing "$platform")
        if [ "$got" != "$expected" ]; then
            why="the listing of $platform differs: $(printf '%s\n' "$got" | tr '\n' ' ')"
            return 1
        fi
    done
}

each_member_holds_its_input() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    package "$dir/out1"
    want 0 "package the release files" || return 1
    for target in $targets; do
        folder=lptr-$version-$(platform_of "$target")
        if ! mkdir "$dir/x-$target" || ! tar -xzf "$dir/out1/release/$folder.tar.gz" -C "$dir/x-$target"; then
            why="cannot unpack the archive of $target"
            return 1
        fi
        x=$dir/x-$target/$folder
        for pair in "lptr:$dir/build/lptr-$target/lptr" "LICENSE-APACHE:$root/LICENSE-APACHE" \
            "NOTICE:$root/NOTICE" "THIRD-PARTY.md:$root/THIRD-PARTY.md"; do
            if ! cmp -s "$x/${pair%%:*}" "${pair#*:}"; then
                why="$target: ${pair%%:*} differs from its input"
                return 1
            fi
        done
        for pair in completions/lptr.bash:lptr-completions-bash.txt completions/_lptr:lptr-completions-zsh.txt \
            completions/lptr.fish:lptr-completions-fish.txt lptr.1:lptr-man.txt; do
            if ! sed 1d "$testdata/${pair#*:}" | cmp -s - "$x/${pair%%:*}"; then
                why="$target: ${pair%%:*} differs from the text of the stand-in lptr"
                return 1
            fi
        done
    done
}

two_runs_give_the_same_files() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    package "$dir/out1"
    want 0 "the first run" || return 1
    # A second later, with new copies of each input file.
    sleep 1
    for target in $targets; do
        cp "$dir/build/lptr-$target/lptr" "$dir/copy" && mv "$dir/copy" "$dir/build/lptr-$target/lptr" || return 1
    done
    package "$dir/out2"
    want 0 "the second run" || return 1
    for name in release/SHA256SUMS formula/lptr.rb release/install.sh; do
        if ! cmp -s "$dir/out1/$name" "$dir/out2/$name"; then
            why="the two runs give another $name"
            return 1
        fi
    done
    for platform in $platforms; do
        name=release/lptr-$version-$platform.tar.gz
        if ! cmp -s "$dir/out1/$name" "$dir/out2/$name"; then
            why="the two runs give another $name"
            return 1
        fi
    done
}

the_checksum_file_names_each_release_file() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    package "$dir/out1"
    want 0 "package the release files" || return 1
    if ! (cd "$dir/out1/release" && sha256sum -c SHA256SUMS) >"$dir/check" 2>&1; then
        why="sha256sum -c SHA256SUMS fails: $(tr '\n' ' ' <"$dir/check")"
        return 1
    fi
    got=$(awk '{ print $2 }' "$dir/out1/release/SHA256SUMS" | tr '\n' ' ')
    expected=$( (for platform in $platforms; do printf 'lptr-%s-%s.tar.gz\n' "$version" "$platform"; done
        echo install.sh) | LC_ALL=C sort | tr '\n' ' ')
    if [ "$got" != "$expected" ]; then
        why="SHA256SUMS names: $got; not: $expected"
        return 1
    fi
    if grep -E -v -q '^[0-9a-f]{64}  [^ ]+$' "$dir/out1/release/SHA256SUMS"; then
        why="SHA256SUMS has a line of another form than sha256sum"
        return 1
    fi
}

the_install_script_and_the_formula_get_the_version_and_the_checksums() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    package "$dir/out1"
    want 0 "package the release files" || return 1
    if ! grep -F -q -e "version='$version'" "$dir/out1/release/install.sh"; then
        why="install.sh holds no version line of $version"
        return 1
    fi
    if grep -q '@[A-Z0-9_a-z-]*@' "$dir/out1/release/install.sh" "$dir/out1/formula/lptr.rb"; then
        why="a rendered file holds a placeholder"
        return 1
    fi
    for platform in $formula_platforms; do
        sum=$(awk -v n="lptr-$version-$platform.tar.gz" '$2 == n { print $1 }' "$dir/out1/release/SHA256SUMS")
        if [ -z "$sum" ] || ! grep -F -q -e "sha256 \"$sum\"" "$dir/out1/formula/lptr.rb"; then
            why="lptr.rb holds no checksum of the $platform archive"
            return 1
        fi
    done
    if grep -F -q -e armv7 "$dir/out1/formula/lptr.rb"; then
        why="lptr.rb names the armv7 archive"
        return 1
    fi
}

# The archive of each platform name holds the lptr file of its build target.
each_archive_has_the_platform_name_of_its_target() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    package "$dir/out1"
    want 0 "package the release files" || return 1
    for pair in x86_64-unknown-linux-gnu:linux-x86_64 aarch64-unknown-linux-gnu:linux-aarch64 \
        armv7-unknown-linux-gnueabihf:linux-armv7 aarch64-apple-darwin:macos-aarch64 \
        x86_64-apple-darwin:macos-x86_64; do
        folder=lptr-$version-${pair#*:}
        got=$(tar -xzOf "$dir/out1/release/$folder.tar.gz" "$folder/lptr" 2>/dev/null)
        if [ "$got" != "the lptr file of ${pair%%:*}" ]; then
            why="the archive $folder.tar.gz holds \"$got\", not the lptr file of ${pair%%:*}"
            return 1
        fi
    done
}

# Compare the names on stdin with the list $1. $2 names their source. The
# order of the names makes no difference. A name that comes twice fails.
same_names() {
    got=$(LC_ALL=C sort | tr '\n' ' ')
    if [ "$got" != "$1 " ]; then
        why="$2 has the platform names: $got; not: $1"
        return 1
    fi
}

# package.sh, install.sh, the formula, and the release workflow name the
# same archives. The formula has no armv7 archive. The names come from the
# archives, from the choice of install.sh, and from the addresses of the
# rendered formula. install.sh can choose one name in two branches, so its
# names count once. In the workflow, they come from the list of the step
# that checks the release files. The line after that list makes the name of
# an archive, so the test reads its format too.
the_platform_names_of_each_file_agree() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    package "$dir/out1"
    want 0 "package the release files" || return 1
    (cd "$dir/out1/release" && ls) | sed -n "s/^lptr-$version-\(.*\)\.tar\.gz\$/\1/p" >"$dir/package-names"
    sed -n "s/^.* platform='\\(.*\\)' ;;\$/\\1/p" "$root/install.sh" |
        LC_ALL=C sort -u >"$dir/install-names"
    sed -n "s|^ *url \".*/lptr-$version-\(.*\)\.tar\.gz\"\$|\1|p" "$dir/out1/formula/lptr.rb" >"$dir/formula-names"
    sed -n 's/^ *for platform in \(.*\); do$/\1/p' "$root/.github/workflows/release.yml" |
        tr ' ' '\n' >"$dir/workflow-names"
    got=$(sed -n '/^ *for platform in .*; do$/{n;s/^ *//;p;}' "$root/.github/workflows/release.yml")
    # The line is shell text of the workflow. This shell must not expand it.
    # shellcheck disable=SC2016
    if [ "$got" != 'printf '\''lptr-%s-%s.tar.gz\n'\'' "$version" "$platform"' ]; then
        why="release.yml makes the name of an archive with the line: $got"
        return 1
    fi
    same_names "$platforms" package.sh <"$dir/package-names" &&
        same_names "$platforms" install.sh <"$dir/install-names" &&
        same_names "$formula_platforms" lptr.rb <"$dir/formula-names" &&
        same_names "$platforms" release.yml <"$dir/workflow-names"
}

a_missing_target_stops_the_script() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    rm "$dir/build/lptr-armv7-unknown-linux-gnueabihf/lptr"
    package "$dir/out1"
    want 1 "a missing target" || return 1
    has_err "package: the lptr file of armv7-unknown-linux-gnueabihf is missing" || return 1
    no_output "$dir/out1"
}

a_missing_license_stops_the_script() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    rm "$dir/tree/NOTICE"
    package "$dir/out1"
    want 1 "a missing license file" || return 1
    has_err "package: the file NOTICE of the tree is missing" || return 1
    no_output "$dir/out1"
}

an_empty_completion_text_stops_the_script() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    write_lptr "$dir/lptr" empty-fish
    package "$dir/out1"
    want 1 "an empty fish script" || return 1
    has_err "wrote no text for: lptr completions fish" || return 1
    no_output "$dir/out1"
}

a_failed_native_lptr_stops_the_script() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    write_lptr "$dir/lptr" man-fails
    package "$dir/out1"
    want 1 "a failed lptr man" || return 1
    has_err "exited 3 for: lptr man" || return 1
    no_output "$dir/out1" || return 1
    # A file that does not start.
    printf 'not a program\n' >"$dir/lptr"
    package "$dir/out1"
    want 1 "a file that does not start" || return 1
    has_err "the native lptr exited" || return 1
    no_output "$dir/out1"
}

# Compare the side files of the stand-in with the starts $1, one
# "<arguments>" line each, and the home $2. The names must be HOME,
# LC_ALL, and PATH. The values must be <home>, C, and /usr/bin:/bin.
# The message shows the name of each variable. It shows the value of
# HOME, LC_ALL, and PATH only, because a test environment can hold a
# token.
same_start_env() {
    names=$(printf '%s\n' "$1" | while IFS= read -r args; do
        printf 'start %s\nHOME\nLC_ALL\nPATH\n' "$args"
    done)
    values=$(printf '%s\n' "$1" | while IFS= read -r args; do
        printf 'start %s\nHOME=%s\nLC_ALL=C\nPATH=/usr/bin:/bin\n' "$args" "$2"
    done)
    if [ "$(cat "$dir/lptr-names")" != "$names" ]; then
        why="the starts of the native lptr got the names: $(tr '\n' ';' <"$dir/lptr-names")"
        return 1
    fi
    if [ "$(cat "$dir/lptr-values")" != "$values" ]; then
        why="the starts of the native lptr got: $(tr '\n' ';' <"$dir/lptr-values")"
        return 1
    fi
}

# Each of the four starts of the native lptr gets exactly HOME, PATH, and
# LC_ALL=C. HOME is the folder home in the temporary folder of package.sh.
# The test itself runs with more variables, and none of them may pass.
the_native_lptr_starts_with_a_clean_environment() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    PACKAGE_TEST_MARK=leak package "$dir/out1"
    want 0 "package the release files" || return 1
    home=$(sed -n 's/^HOME=//p' "$dir/lptr-values" | head -n 1)
    case $home in
        "$dir"/.package.*/home) ;;
        *)
            why="the native lptr got HOME=$home, not a folder home in the temporary folder"
            return 1
            ;;
    esac
    same_start_env "completions bash
completions fish
completions zsh
man" "$home"
}

# A value with a line break reaches the stand-in, as a package.sh with no
# "env -i" would give it. The last line of the value looks like a name
# with "=". The check fails and names the variable. No part of the value
# is in a side file or in the message.
a_leaked_value_with_a_line_break_does_not_print() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    value=$(printf 'TESTVALUEONE\nQUJD=')
    env -i HOME="$dir/home" LC_ALL=C PATH=/usr/bin:/bin PACKAGE_TEST_MARK="$value" "$dir/lptr" man >/dev/null
    if same_start_env man "$dir/home"; then
        why="the check passes a start with the variable PACKAGE_TEST_MARK"
        return 1
    fi
    case $why in
        *TESTVALUEONE* | *QUJD*)
            why="the message holds a part of the value"
            return 1
            ;;
        *"HOME;LC_ALL;PACKAGE_TEST_MARK;PATH;"*) ;;
        *)
            why="the message does not name the variable PACKAGE_TEST_MARK"
            return 1
            ;;
    esac
    if grep -q -e TESTVALUEONE -e QUJD "$dir/lptr-names" "$dir/lptr-values"; then
        why="a side file holds a part of the value"
        return 1
    fi
}

# The signature must stay the last change of a macOS file. So the SHA-256
# of lptr in each archive equals the SHA-256 of its input file. The input
# of each target holds every byte value, so a change of any byte shows.
the_lptr_of_each_archive_has_the_digest_of_its_input() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    for target in $targets; do
        LC_ALL=C awk 'BEGIN { for (i = 0; i < 256; i++) printf "%c", i }' >"$dir/build/lptr-$target/lptr" &&
            printf '%s\n' "$target" >>"$dir/build/lptr-$target/lptr" || return 1
    done
    package "$dir/out1"
    want 0 "package the release files" || return 1
    for target in $targets; do
        folder=lptr-$version-$(platform_of "$target")
        want_sum=$(sha256sum <"$dir/build/lptr-$target/lptr")
        if ! got_sum=$(tar -xzOf "$dir/out1/release/$folder.tar.gz" "$folder/lptr" | sha256sum); then
            why="cannot read lptr from the archive of $target"
            return 1
        fi
        if [ "$got_sum" != "$want_sum" ]; then
            why="$target: the SHA-256 of lptr in the archive differs from its input"
            return 1
        fi
    done
}

package_usage_errors_exit_2() {
    make_inputs || { why="cannot make the inputs"; return 1; }
    run "$here/package.sh" "$version" "$time" "$dir/build" "$dir/tree" "$dir/out1"
    want 2 "five arguments" || return 1
    run "$here/package.sh" "v$version" "$time" "$dir/build" "$dir/tree" "$dir/out1" "$dir/lptr"
    want 2 "a version with a v" || return 1
    has_err "package: the version v$version does not have the form" || return 1
    run "$here/package.sh" "$version" "-1" "$dir/build" "$dir/tree" "$dir/out1" "$dir/lptr"
    want 2 "a time that is not a number" || return 1
    has_err "package: the time -1 is not a number" || return 1
    no_output "$dir/out1" || return 1
    mkdir "$dir/out1" && printf 'keep\n' >"$dir/out1/file"
    package "$dir/out1"
    want 2 "an output folder that exists" || return 1
    has_err "package: the output folder $dir/out1 exists" || return 1
    if [ "$(ls -A "$dir/out1")" != file ]; then
        why="package.sh changed an output folder that exists"
        return 1
    fi
}

tests="
package_writes_the_release_files
each_archive_has_the_members_modes_and_owner_of_the_layout
each_member_holds_its_input
two_runs_give_the_same_files
the_checksum_file_names_each_release_file
the_install_script_and_the_formula_get_the_version_and_the_checksums
each_archive_has_the_platform_name_of_its_target
the_platform_names_of_each_file_agree
a_missing_target_stops_the_script
a_missing_license_stops_the_script
an_empty_completion_text_stops_the_script
a_failed_native_lptr_stops_the_script
the_native_lptr_starts_with_a_clean_environment
a_leaked_value_with_a_line_break_does_not_print
the_lptr_of_each_archive_has_the_digest_of_its_input
package_usage_errors_exit_2
"

passed=0
failed=0
for test in $tests; do
    dir=$work/$test
    mkdir "$dir" || { printf 'test-package: cannot make %s\n' "$dir" >&2; exit 2; }
    why=
    if "$test"; then
        echo "pass $test"
        passed=$((passed + 1))
    else
        printf 'FAIL %s: %s\n' "$test" "${why:-no cause recorded}"
        failed=$((failed + 1))
    fi
done
echo "test-package: $passed passed, $failed failed"
if [ "$failed" -ne 0 ]; then
    exit 1
fi
