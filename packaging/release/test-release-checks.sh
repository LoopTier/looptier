#!/bin/sh
# Test the check scripts of the release workflow.
#
# Usage: test-release-checks.sh [<lptr file>]
#
# Each test prints one line: "pass <test>", "FAIL <test>: <cause>", or
# "skip <test>: <reason>". A skipped test did not run, and it is not a
# pass. The last line gives the three counts.
#
# Two glibc tests need a Linux lptr file that needs a glibc above 2.35.
# The argument names it, or else the variable RELEASE_CHECKS_LPTR. With
# neither, the two tests skip. A named file fails both tests when it does
# not exist or when readelf shows no glibc version in it. It also fails
# them when it needs glibc 2.35 or lower. The other tests read recorded tool output from the folder
# testdata. Each file there names its tool and version.
#
# Exit codes:
#   0  no test failed
#   1  one test or more failed
#   2  a usage error, or the script cannot make its temporary folder
set -u

if [ "$#" -gt 1 ]; then
    echo "usage: test-release-checks.sh [<lptr file>]" >&2
    exit 2
fi
lptr_file=${1:-${RELEASE_CHECKS_LPTR:-}}

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
if ! work=$(mktemp -d "${TMPDIR:-/tmp}/release-checks.XXXXXX"); then
    echo "test-release-checks: cannot make a temporary folder" >&2
    exit 2
fi
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# A fake tool prints a recorded file of testdata. The last argument names
# that file; the fake drops its comment lines. The scripts under test take
# the fake from the variables READELF and OTOOL.
testdata=$here/testdata
fake=$work/fake-tool
cat >"$fake" <<'EOF'
#!/bin/sh
for last in "$@"; do :; done
grep -v '^#' "$last"
EOF
chmod +x "$fake" || { printf 'test-release-checks: cannot make %s\n' "$fake" >&2; exit 2; }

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
        why="$2: exit $status, expected $1; stderr: $(head -c 400 "$dir/err" | tr '\n' ' ')"
        return 1
    fi
}

# Find a fixed text in stdout or in stderr of the last command.
has_out() {
    if ! grep -F -q -e "$1" "$dir/out"; then
        why="$2: stdout does not hold \"$1\": $(head -c 400 "$dir/out" | tr '\n' ' ')"
        return 1
    fi
}
has_err() {
    if ! grep -F -q -e "$1" "$dir/err"; then
        why="$2: stderr does not hold \"$1\": $(head -c 400 "$dir/err" | tr '\n' ' ')"
        return 1
    fi
}

# Write a skip reason. The test function then returns 0.
skip_because() {
    skip_reason=$1
}

# The fixtures of the check-tag tests.
write_manifest() {
    cat >"$dir/Cargo.toml" <<EOF
[package]
version = "7.7.7"

[workspace]
members = ["crates/a"]

[workspace.package]
version = "$1"
edition = "2024"
EOF
}

write_changelog() {
    cat >"$dir/CHANGELOG.md" <<'EOF'
# Changelog

## [Unreleased]

## [1.2.30] - 2030-01-01

- A line of another version.

## 1.2.3

- A heading without brackets is not a section.

## [1.2.3-rc.1] - 2026-12-01

- A line of the pre-release.

## [1.2.3] - 2026-12-05


### Added

- The first line.

- The second line.


[1.2.3]: https://example.invalid/v1.2.3
EOF
}

a_wrong_tag_fails() {
    write_manifest 1.2.3
    write_changelog
    run "$here/check-tag.sh" v9.9.9 "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 1 "tag v9.9.9" &&
        has_err 9.9.9 "tag v9.9.9" &&
        has_err 1.2.3 "tag v9.9.9"
}

a_missing_changelog_section_fails() {
    write_manifest 1.2.3
    write_changelog
    # The file keeps the sections 1.2.30 and 1.2.3-rc.1, and "## 1.2.3".
    if ! grep -v -F -e '## [1.2.3] - 2026-12-05' "$dir/CHANGELOG.md" >"$dir/cut.md" ||
        ! mv "$dir/cut.md" "$dir/CHANGELOG.md"; then
        why="cannot cut the fixture"
        return 1
    fi
    run "$here/check-tag.sh" v1.2.3 "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 1 "no section 1.2.3" &&
        has_err "## [1.2.3]" "no section 1.2.3"
}

an_equal_tag_passes() {
    write_manifest 1.2.3
    write_changelog
    run "$here/check-tag.sh" v1.2.3 "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 0 "tag v1.2.3" &&
        has_out "equals the workspace version" "tag v1.2.3"
}

a_pre_release_tag_of_a_release_version_fails() {
    write_manifest 1.2.3
    write_changelog
    run "$here/check-tag.sh" v1.2.3-rc.1 "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 1 "tag v1.2.3-rc.1 on version 1.2.3" &&
        has_err 1.2.3-rc.1 "tag v1.2.3-rc.1 on version 1.2.3"
}

a_pre_release_tag_of_an_equal_version_passes() {
    write_manifest 1.2.3-rc.1
    write_changelog
    run "$here/check-tag.sh" v1.2.3-rc.1 "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 0 "tag v1.2.3-rc.1 on version 1.2.3-rc.1" &&
        has_out "equals the workspace version" "tag v1.2.3-rc.1 on version 1.2.3-rc.1"
}

a_tag_of_another_form_fails() {
    write_manifest 1.2.3
    write_changelog
    for tag in 1.2.3 v1.2 v1.2.3.4 v1.2.3-beta.1 v1.2.3-rc. v1.2.3-rc.1x "v1.2.3
v1.2.3"; do
        run "$here/check-tag.sh" "$tag" "$dir/Cargo.toml" "$dir/CHANGELOG.md"
        want 1 "tag $tag" && has_err "does not have the form" "tag $tag" || return 1
    done
}

# The echo of dash cuts a line at "\c". The scripts print a path with
# printf, so the whole line stays.
a_path_with_a_backslash_prints_whole() {
    write_manifest 1.2.3
    write_changelog
    mv "$dir/CHANGELOG.md" "$dir/log\\c.md" || { why="cannot rename the fixture"; return 1; }
    run "$here/check-tag.sh" v1.2.3 "$dir/Cargo.toml" "$dir/log\\c.md"
    want 0 "the path log\\c.md" &&
        has_out "log\\c.md has its section" "the path log\\c.md"
}

a_heading_with_more_text_is_not_a_section() {
    write_manifest 1.2.3
    printf '%s\n' '# Changelog' '' '## [1.2.3]x' '' '- A line under a wrong heading.' >"$dir/CHANGELOG.md"
    run "$here/check-tag.sh" v1.2.3 "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 1 "heading ## [1.2.3]x" &&
        has_err "has no section" "heading ## [1.2.3]x"
}

an_empty_changelog_section_fails() {
    write_manifest 1.2.30
    cat >"$dir/CHANGELOG.md" <<'EOF'
# Changelog

## [1.2.30] - 2030-01-01


## [1.2.3] - 2026-12-05

- A line of another version.
EOF
    run "$here/check-tag.sh" v1.2.30 "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 1 "empty section 1.2.30" &&
        has_err "is empty" "empty section 1.2.30"
}

the_section_text_prints_on_request() {
    write_manifest 1.2.3
    write_changelog
    printf '%s\n' '### Added' '' '- The first line.' '' '- The second line.' >"$dir/expected"
    run "$here/check-tag.sh" --print-section v1.2.3 "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 0 "--print-section v1.2.3" || return 1
    if ! cmp -s "$dir/expected" "$dir/out"; then
        why="--print-section v1.2.3: the text differs: $(diff "$dir/expected" "$dir/out" | tr '\n' ' ')"
        return 1
    fi
}

the_tree_version_has_a_tag_and_a_section() {
    cp "$root/Cargo.toml" "$dir/Cargo.toml" || { why="cannot copy Cargo.toml"; return 1; }
    cp "$root/CHANGELOG.md" "$dir/CHANGELOG.md" || { why="cannot copy CHANGELOG.md"; return 1; }
    # An own read of the version, not the read of the script under test.
    version=$(sed -n '/^\[workspace\.package\]$/,/^\[/s/^version = "\(.*\)"$/\1/p' "$dir/Cargo.toml")
    if [ -z "$version" ]; then
        why="no version in the [workspace.package] table of $root/Cargo.toml"
        return 1
    fi
    run "$here/check-tag.sh" "v$version" "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 0 "tag v$version on the tree" &&
        has_out "equals the workspace version" "tag v$version on the tree" || return 1
    # The second tag has the other form of the same version. A pre-release
    # version gets its release tag. A release version gets a pre-release tag.
    case $version in
        *-rc.*) other=${version%%-rc.*} ;;
        *) other=$version-rc.1 ;;
    esac
    run "$here/check-tag.sh" "v$other" "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 1 "tag v$other on the tree" &&
        has_err "but the workspace version is $version" "tag v$other on the tree"
}

check_tag_usage_errors_exit_2() {
    write_manifest 1.2.3
    write_changelog
    run "$here/check-tag.sh"
    want 2 "no argument" && has_err "usage: check-tag.sh" "no argument" || return 1
    run "$here/check-tag.sh" v1.2.3 "$dir/Cargo.toml"
    want 2 "two arguments" && has_err "usage: check-tag.sh" "two arguments" || return 1
    run "$here/check-tag.sh" --print-section v1.2.3 "$dir/Cargo.toml"
    want 2 "--print-section and two arguments" &&
        has_err "usage: check-tag.sh" "--print-section and two arguments" || return 1
    run "$here/check-tag.sh" --notes v1.2.3 "$dir/Cargo.toml"
    want 2 "an unknown option" && has_err "usage: check-tag.sh" "an unknown option" || return 1
    run "$here/check-tag.sh" v1.2.3 "$dir/absent.toml" "$dir/CHANGELOG.md"
    want 2 "a missing Cargo.toml" && has_err "cannot read" "a missing Cargo.toml" || return 1
    run "$here/check-tag.sh" v1.2.3 "$dir/Cargo.toml" "$dir/absent.md"
    want 2 "a missing CHANGELOG.md" && has_err "cannot read" "a missing CHANGELOG.md" || return 1
    printf '[package]\nversion = "1.2.3"\n' >"$dir/package-only.toml"
    run "$here/check-tag.sh" v1.2.3 "$dir/package-only.toml" "$dir/CHANGELOG.md"
    want 2 "no [workspace.package] version" &&
        has_err "[workspace.package]" "no [workspace.package] version"
}

# The highest GLIBC_ version of a file, by an own read: sort with one
# numeric key for each part.
measured_glibc() {
    LC_ALL=C readelf -V -W -- "$1" | grep -o 'GLIBC_[0-9][0-9.]*' | sed 's/^GLIBC_//' |
        LC_ALL=C sort -u -t . -k 1,1n -k 2,2n -k 3,3n | tail -n 1
}

# The lptr file, a skip reason, or a cause of failure. With no named
# file, the tests skip. A named file must need a glibc above 2.35, or
# the tests fail. A test that calls this function returns 0 on a skip
# and 1 on a failure.
lptr_measured() {
    if [ -z "$lptr_file" ]; then
        skip_because "no lptr file: give it as the argument or in RELEASE_CHECKS_LPTR"
        return 1
    fi
    if [ ! -f "$lptr_file" ]; then
        why="the named lptr file $lptr_file does not exist"
        return 1
    fi
    measured=$(measured_glibc "$lptr_file")
    if [ -z "$measured" ]; then
        why="readelf shows no glibc version in the named lptr file $lptr_file"
        return 1
    fi
    if [ "$(printf '%s\n' "$measured" 2.35 | LC_ALL=C sort -t . -k 1,1n -k 2,2n | tail -n 1)" = 2.35 ]; then
        why="the named lptr file $lptr_file needs glibc $measured, not a version above 2.35, so it cannot test the floor"
        return 1
    fi
}

a_file_above_the_floor_fails() {
    lptr_measured || { [ -n "$skip_reason" ]; return; }
    run "$here/glibc-floor.sh" 2.35 "$lptr_file"
    want 1 "floor 2.35 on $lptr_file" &&
        has_out "needs glibc $measured" "floor 2.35 on $lptr_file" &&
        has_err "above the floor 2.35" "floor 2.35 on $lptr_file"
}

a_file_at_the_floor_passes() {
    lptr_measured || { [ -n "$skip_reason" ]; return; }
    run "$here/glibc-floor.sh" "$measured" "$lptr_file"
    want 0 "floor $measured on $lptr_file" &&
        has_out "needs glibc $measured" "floor $measured on $lptr_file"
}

# A named file that cannot test the floor fails. A readelf fake prints
# two recorded files. One is a static file with no glibc version, and one
# needs glibc 2.34.
a_named_file_that_cannot_test_the_floor_fails() {
    if ! { mkdir "$dir/bin" && ln -s "$fake" "$dir/bin/readelf"; }; then
        why="cannot make the readelf fake"
        return 1
    fi
    for case in "readelf-static-ldconfig.txt:readelf shows no glibc version" \
        "readelf-coreutils-true.txt:needs glibc 2.34, not a version above 2.35"; do
        result=$(
            PATH=$dir/bin:$PATH
            lptr_file=$testdata/${case%%:*}
            why=
            skip_reason=
            if lptr_measured; then
                echo "lptr_measured returned 0"
            fi
            if [ -n "$skip_reason" ]; then
                printf 'skip: %s\n' "$skip_reason"
            fi
            printf 'why: %s\n' "$why"
        )
        case $result in
            *"why: "*"${case#*:}"*) ;;
            *)
                why="the named file ${case%%:*}: no failure with \"${case#*:}\": $(printf '%s' "$result" | tr '\n' ' ')"
                return 1
                ;;
        esac
        case $result in
            *"returned 0"* | *"skip: "*)
                why="the named file ${case%%:*}: a pass or a skip: $(printf '%s' "$result" | tr '\n' ' ')"
                return 1
                ;;
        esac
    done
}

# The recorded file needs GLIBC_2.34 at most. It also names GLIBC_2.4,
# which a text compare takes as higher.
the_glibc_compare_is_numeric() {
    true_file=$testdata/readelf-coreutils-true.txt
    for case in 2.4:1 2.33:1 2.34:0 2.34.0:0 2.35:0 3:0; do
        floor=${case%:*}
        run env READELF="$fake" "$here/glibc-floor.sh" "$floor" "$true_file"
        want "${case#*:}" "floor $floor" &&
            has_out "needs glibc 2.34" "floor $floor" || return 1
    done
}

# The recorded file needs GLIBC_2.36 at most, and GLIBC_ABI_DT_RELR.
a_glibc_name_without_a_number_fails() {
    abi_file=$testdata/readelf-getconf-abi-name.txt
    run env READELF="$fake" "$here/glibc-floor.sh" 2.41 "$abi_file"
    want 1 "floor 2.41 on a file with GLIBC_ABI_DT_RELR" &&
        has_out "needs glibc 2.36" "floor 2.41 on a file with GLIBC_ABI_DT_RELR" &&
        has_err "needs GLIBC_ABI_DT_RELR, a name without a version number" "floor 2.41 on a file with GLIBC_ABI_DT_RELR" || return 1
    run env READELF="$fake" "$here/glibc-floor.sh" 2.35 "$abi_file"
    want 1 "floor 2.35 on a file with GLIBC_ABI_DT_RELR" &&
        has_err "above the floor 2.35" "floor 2.35 on a file with GLIBC_ABI_DT_RELR" &&
        has_err "needs GLIBC_ABI_DT_RELR" "floor 2.35 on a file with GLIBC_ABI_DT_RELR"
}

a_file_with_no_glibc_version_fails() {
    run env READELF="$fake" "$here/glibc-floor.sh" 2.35 "$testdata/readelf-static-ldconfig.txt"
    want 1 "static file" &&
        has_err "name no glibc version" "static file"
}

every_file_is_checked() {
    true_file=$testdata/readelf-coreutils-true.txt
    run env READELF="$fake" "$here/glibc-floor.sh" 2.35 "$testdata/readelf-static-ldconfig.txt" "$true_file"
    want 1 "static file, then true" &&
        has_out "$true_file needs glibc 2.34" "static file, then true" || return 1
    run env READELF="$fake" "$here/glibc-floor.sh" 2.35 "$dir/absent" "$true_file"
    want 2 "missing file, then true" &&
        has_out "$true_file needs glibc 2.34" "missing file, then true" || return 1
    run env READELF="$fake" "$here/glibc-floor.sh" 2.30 "$true_file" "$testdata/readelf-static-ldconfig.txt"
    want 1 "true above the floor, then static file" &&
        has_err "name no glibc version" "true above the floor, then static file" || return 1
    run env READELF="$fake" "$here/glibc-floor.sh" 2.30 "$dir/absent" "$true_file"
    want 2 "missing file, then true above the floor" &&
        has_err "above the floor 2.30" "missing file, then true above the floor"
}

a_file_that_readelf_cannot_read_is_refused() {
    if ! command -v readelf >/dev/null 2>&1; then
        skip_because "this host has no readelf"
        return 0
    fi
    printf 'not an ELF file\n' >"$dir/text"
    run "$here/glibc-floor.sh" 2.35 "$dir/text"
    want 2 "a text file" &&
        has_err "cannot read" "a text file" || return 1
    run env READELF=false "$here/glibc-floor.sh" 2.35 "$testdata/readelf-coreutils-true.txt"
    want 2 "a readelf that fails" &&
        has_err "false cannot read" "a readelf that fails"
}

glibc_floor_usage_errors_exit_2() {
    true_file=$testdata/readelf-coreutils-true.txt
    run "$here/glibc-floor.sh"
    want 2 "no argument" && has_err "usage: glibc-floor.sh" "no argument" || return 1
    run "$here/glibc-floor.sh" 2.35
    want 2 "no file" && has_err "usage: glibc-floor.sh" "no file" || return 1
    for floor in 2.x v2.35 2. .35 ""; do
        run env READELF="$fake" "$here/glibc-floor.sh" "$floor" "$true_file"
        want 2 "floor '$floor'" &&
            has_err "is not a version such as 2.35" "floor '$floor'" || return 1
    done
    run env READELF="$fake" "$here/glibc-floor.sh" "2.35
3" "$true_file"
    want 2 "a floor with a newline" &&
        has_err "is not a version such as 2.35" "a floor with a newline"
}

# The release text tests. Each Linux file of $dir/build is a recorded
# readelf output, and the fake prints it. The arguments are pairs
# <target>:<file of testdata>. The default pairs give three floors:
# xeyes needs glibc 2.35, true needs 2.34, and hspell needs 2.14.
write_build() {
    [ "$#" -gt 0 ] || set -- x86_64-unknown-linux-gnu:readelf-x11-apps-xeyes.txt \
        aarch64-unknown-linux-gnu:readelf-coreutils-true.txt \
        armv7-unknown-linux-gnueabihf:readelf-hspell.txt
    mkdir "$dir/build" || return 1
    for pair in "$@"; do
        mkdir "$dir/build/lptr-${pair%%:*}" &&
            cp "$testdata/${pair#*:}" "$dir/build/lptr-${pair%%:*}/lptr" || return 1
    done
}

release_text() {
    run env READELF="$fake" "$here/release-text.sh" "$1" "$dir/Cargo.toml" "$dir/CHANGELOG.md" 2.35 "$dir/build"
}

# Print the text after the section. It holds the floors $1, $2, and $3 of
# the x86_64, aarch64, and armv7 files, and the macOS lines.
requirements() {
    printf '%s\n' '' '### Requirements' '' \
        "- linux-x86_64: glibc $1 or later" \
        "- linux-aarch64: glibc $2 or later" \
        "- linux-armv7: glibc $3 or later" \
        '- macOS 13 or later' '' \
        'A bare program takes no stapled ticket, so macOS gets the ticket online at the first start.' \
        'So the first start of the macOS file needs a network path to Apple.'
}

# Compare stdout of the last command with $dir/expected.
same_text() {
    if ! cmp -s "$dir/expected" "$dir/out"; then
        why="$1: the text differs: $(diff "$dir/expected" "$dir/out" | head -c 600 | tr '\n' ' ')"
        return 1
    fi
}

# A failed run prints no text, so no part of a text reaches a release.
no_text() {
    if [ -s "$dir/out" ]; then
        why="$1: the failed run printed text: $(head -c 300 "$dir/out" | tr '\n' ' ')"
        return 1
    fi
}

the_release_text_of_a_version_has_its_section_and_requirements() {
    write_manifest 1.2.3
    write_changelog
    write_build || { why="cannot make the build folder"; return 1; }
    { printf '%s\n' '### Added' '' '- The first line.' '' '- The second line.'
        requirements 2.35 2.34 2.14; } >"$dir/expected"
    release_text v1.2.3
    want 0 "release text of v1.2.3" && same_text "release text of v1.2.3"
}

the_release_text_of_a_pre_release_has_its_section() {
    write_manifest 1.2.3-rc.1
    write_changelog
    write_build || { why="cannot make the build folder"; return 1; }
    { printf '%s\n' '- A line of the pre-release.'
        requirements 2.35 2.34 2.14; } >"$dir/expected"
    release_text v1.2.3-rc.1
    want 0 "release text of v1.2.3-rc.1" && same_text "release text of v1.2.3-rc.1"
}

a_release_text_with_no_section_fails() {
    write_manifest 1.2.3
    write_changelog
    write_build || { why="cannot make the build folder"; return 1; }
    if ! grep -v -F -e '## [1.2.3] - 2026-12-05' "$dir/CHANGELOG.md" >"$dir/cut.md" ||
        ! mv "$dir/cut.md" "$dir/CHANGELOG.md"; then
        why="cannot cut the fixture"
        return 1
    fi
    release_text v1.2.3
    want 1 "no section 1.2.3" &&
        has_err "has no section" "no section 1.2.3" &&
        no_text "no section 1.2.3"
}

# The section of the version is the last text of the file. No heading
# and no link line follows it, and the file ends with no new line.
the_release_text_takes_the_last_section_of_the_file() {
    write_manifest 1.2.3
    printf '%s\n' '# Changelog' '' '## [1.2.4] - 2027-01-01' '' '- A later line.' '' \
        '## [1.2.3] - 2026-12-05' '' '### Fixed' '' >"$dir/CHANGELOG.md"
    printf '%s' '- The last line.' >>"$dir/CHANGELOG.md"
    write_build || { why="cannot make the build folder"; return 1; }
    { printf '%s\n' '### Fixed' '' '- The last line.'
        requirements 2.35 2.34 2.14; } >"$dir/expected"
    release_text v1.2.3
    want 0 "the last section" && same_text "the last section"
}

# Each line names the floor of the file of its own target.
the_release_text_names_the_floor_of_each_linux_file() {
    write_manifest 1.2.3
    write_changelog
    write_build x86_64-unknown-linux-gnu:readelf-hspell.txt \
        aarch64-unknown-linux-gnu:readelf-x11-apps-xeyes.txt \
        armv7-unknown-linux-gnueabihf:readelf-coreutils-true.txt || {
        why="cannot make the build folder"
        return 1
    }
    { printf '%s\n' '### Added' '' '- The first line.' '' '- The second line.'
        requirements 2.14 2.35 2.34; } >"$dir/expected"
    release_text v1.2.3
    want 0 "three other floors" && same_text "three other floors"
}

# A Linux file with no floor stops the text. The test uses a missing
# file, a static file, and a file above the floor.
a_release_text_with_a_missing_floor_fails() {
    write_manifest 1.2.3
    write_changelog
    write_build x86_64-unknown-linux-gnu:readelf-x11-apps-xeyes.txt \
        aarch64-unknown-linux-gnu:readelf-coreutils-true.txt || {
        why="cannot make the build folder"
        return 1
    }
    release_text v1.2.3
    want 1 "no armv7 file" &&
        has_err "the lptr file of armv7-unknown-linux-gnueabihf is missing" "no armv7 file" &&
        no_text "no armv7 file" || return 1
    if ! mkdir "$dir/build/lptr-armv7-unknown-linux-gnueabihf" ||
        ! cp "$testdata/readelf-static-ldconfig.txt" "$dir/build/lptr-armv7-unknown-linux-gnueabihf/lptr"; then
        why="cannot copy the static file"
        return 1
    fi
    release_text v1.2.3
    want 1 "a static armv7 file" &&
        has_err "glibc-floor.sh exited 1 for armv7-unknown-linux-gnueabihf" "a static armv7 file" &&
        no_text "a static armv7 file" || return 1
    cp "$testdata/readelf-getconf-abi-name.txt" "$dir/build/lptr-armv7-unknown-linux-gnueabihf/lptr" || {
        why="cannot copy the file above the floor"
        return 1
    }
    release_text v1.2.3
    want 1 "an armv7 file above the floor" &&
        has_err "above the floor 2.35" "an armv7 file above the floor" &&
        no_text "an armv7 file above the floor"
}

release_text_usage_errors_exit_2() {
    write_manifest 1.2.3
    write_changelog
    write_build || { why="cannot make the build folder"; return 1; }
    run "$here/release-text.sh" v1.2.3 "$dir/Cargo.toml" "$dir/CHANGELOG.md" 2.35
    want 2 "four arguments" && has_err "usage: release-text.sh" "four arguments" || return 1
    run env READELF="$fake" "$here/release-text.sh" v1.2.3 "$dir/Cargo.toml" "$dir/absent.md" 2.35 "$dir/build"
    want 2 "a missing CHANGELOG.md" && has_err "cannot read" "a missing CHANGELOG.md" &&
        no_text "a missing CHANGELOG.md" || return 1
    run env READELF="$fake" "$here/release-text.sh" v1.2.3 "$dir/Cargo.toml" "$dir/CHANGELOG.md" 2.x "$dir/build"
    want 2 "a floor of another form" && has_err "is not a version such as 2.35" "a floor of another form" &&
        no_text "a floor of another form"
}

# The macOS tests read recorded otool output through the fake.
mac() {
    run env OTOOL="$fake" "$here/macos-floor.sh" "$@"
}

a_mac_file_at_the_minimum_passes() {
    file=$testdata/otool-macos-13.0-arm64.txt
    for minimum in 13.0 13 13.0.0; do
        mac "$minimum" "$file"
        want 0 "minimum $minimum on 13.0" &&
            has_out "minimum macOS 13.0" "minimum $minimum on 13.0" || return 1
    done
}

a_mac_file_with_another_minimum_fails() {
    mac 13.0 "$testdata/otool-macos-12.0-x86_64.txt"
    want 1 "minimum 13.0 on 12.0" &&
        has_err "names the minimum macOS 12.0, not 13.0" "minimum 13.0 on 12.0" || return 1
    for minimum in 14.0 13.1 13.0.1 12.9; do
        mac "$minimum" "$testdata/otool-macos-13.0-arm64.txt"
        want 1 "minimum $minimum on 13.0" &&
            has_err "names the minimum macOS 13.0, not $minimum" "minimum $minimum on 13.0" || return 1
    done
}

a_mac_file_without_a_build_version_fails() {
    mac 10.13 "$testdata/otool-version-min-10.13-x86_64.txt"
    want 1 "an LC_VERSION_MIN_MACOSX file" &&
        has_err ", image 1, has 0 LC_BUILD_VERSION commands, not 1" "an LC_VERSION_MIN_MACOSX file"
}

# The fixtures below come from the recorded files: two files in a row
# give a file of two images.
each_image_needs_one_build_version() {
    good=$testdata/otool-macos-13.0-arm64.txt
    cat "$good" "$good" >"$dir/two-good.txt"
    mac 13.0 "$dir/two-good.txt"
    want 0 "two images of 13.0" || return 1
    if [ "$(grep -c -F "names the platform 1 and the minimum macOS 13.0" "$dir/out")" -ne 2 ]; then
        why="two images of 13.0: stdout does not hold two lines: $(tr '\n' ' ' <"$dir/out")"
        return 1
    fi
    cat "$good" "$testdata/otool-macos-12.0-x86_64.txt" >"$dir/good-and-12.txt"
    mac 13.0 "$dir/good-and-12.txt"
    want 1 "images of 13.0 and 12.0" &&
        has_err "names the minimum macOS 12.0, not 13.0" "images of 13.0 and 12.0" || return 1
    # Image 1 has no build version command, and image 2 has two.
    {
        cat "$testdata/otool-version-min-10.13-x86_64.txt" "$good"
        sed -n '/^Load command 1$/,/^ *ntools/p' "$good" | sed 's/^Load command 1$/Load command 4/'
    } >"$dir/zero-and-two.txt"
    mac 13.0 "$dir/zero-and-two.txt"
    want 1 "images with 0 and 2 commands" &&
        has_err ", image 1, has 0 LC_BUILD_VERSION commands, not 1" "images with 0 and 2 commands" &&
        has_err ", image 2, has 2 LC_BUILD_VERSION commands, not 1" "images with 0 and 2 commands"
}

a_build_version_with_no_minimum_fails() {
    grep -v 'minos' "$testdata/otool-macos-13.0-arm64.txt" >"$dir/no-minos.txt"
    # With the minimum 0, only the check of an empty value finds the gap.
    for minimum in 13.0 0; do
        mac "$minimum" "$dir/no-minos.txt"
        want 1 "no minos, minimum $minimum" &&
            has_err "names the minimum macOS , not $minimum" "no minos, minimum $minimum" || return 1
    done
}

a_path_that_starts_with_a_dash_is_read() {
    cp "$testdata/otool-macos-13.0-arm64.txt" "$dir/-13.0.txt" || { why="cannot copy the fixture"; return 1; }
    cd "$dir" || { why="cannot enter $dir"; return 1; }
    mac 13.0 -13.0.txt
    cd "$work" || { why="cannot enter $work"; return 1; }
    want 0 "the path -13.0.txt" &&
        has_out "-13.0.txt names the platform 1 and the minimum macOS 13.0" "the path -13.0.txt"
}

a_file_of_another_platform_fails() {
    mac 16.0 "$testdata/otool-ios-16.0-arm64.txt"
    want 1 "an iOS file" &&
        has_err "names the platform 2, not 1 (macOS)" "an iOS file"
}

a_file_that_is_not_mach_o_is_refused() {
    mac 13.0 "$testdata/otool-not-mach-o.txt"
    want 2 "a C source file" &&
        has_err "no load command" "a C source file"
}

every_mac_file_is_checked() {
    good=$testdata/otool-macos-13.0-arm64.txt
    mac 13.0 "$testdata/otool-macos-12.0-x86_64.txt" "$good"
    want 1 "12.0, then 13.0" &&
        has_out "$good names the platform 1 and the minimum macOS 13.0" "12.0, then 13.0" || return 1
    mac 13.0 "$dir/absent" "$good"
    want 2 "missing file, then 13.0" &&
        has_out "$good names the platform 1 and the minimum macOS 13.0" "missing file, then 13.0" || return 1
    mac 13.0 "$testdata/otool-not-mach-o.txt" "$testdata/otool-macos-12.0-x86_64.txt"
    want 2 "not Mach-O, then 12.0" &&
        has_err "names the minimum macOS 12.0, not 13.0" "not Mach-O, then 12.0"
}

macos_floor_usage_errors_exit_2() {
    good=$testdata/otool-macos-13.0-arm64.txt
    mac
    want 2 "no argument" && has_err "usage: macos-floor.sh" "no argument" || return 1
    mac 13.0
    want 2 "no file" && has_err "usage: macos-floor.sh" "no file" || return 1
    for minimum in 13.x v13.0 13. .0 ""; do
        mac "$minimum" "$good"
        want 2 "minimum '$minimum'" &&
            has_err "is not a version such as 13.0" "minimum '$minimum'" || return 1
    done
    run env OTOOL=false "$here/macos-floor.sh" 13.0 "$good"
    want 2 "an otool that fails" &&
        has_err "false cannot read" "an otool that fails"
}

# Two checksum values of the render tests.
sum_a=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
sum_b=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210

# The hook scan prints each path whole. The echo of dash would cut a
# line at the "\c" of the path.
hook_scan_prints_a_path_with_a_backslash_whole() {
    printf 'no hook name here\n' >"$dir/clean\\c"
    run "$here/hook-scan.sh" "$dir/clean\\c"
    want 0 "a file with no hook name" &&
        has_out "clean\\c holds none of the" "a file with no hook name" || return 1
    printf 'text LPTR_TEST_WARM text\n' >"$dir/hook\\c"
    run "$here/hook-scan.sh" "$dir/hook\\c"
    want 1 "a file with a hook name" &&
        has_err "hook\\c holds the test hook name LPTR_TEST_WARM" "a file with a hook name" || return 1
    run "$here/hook-scan.sh" "$dir/absent\\c"
    want 2 "an absent file" &&
        has_err "cannot read $dir/absent\\c" "an absent file"
}

write_template() {
    cat >"$dir/template" <<'EOF'
version="@VERSION@"
url "https://example.invalid/v@VERSION@/lptr-@VERSION@-macos-aarch64.tar.gz"
sha256 "@SHA256_macos-aarch64@"
sha256 "@SHA256_linux-x86_64@"
an @ sign alone and @OTHER@ stay
EOF
    cp "$dir/template" "$dir/template.before"
}

render_writes_the_version_and_the_checksums() {
    write_template
    cat >"$dir/expected" <<EOF
version="0.1.0-rc.1"
url "https://example.invalid/v0.1.0-rc.1/lptr-0.1.0-rc.1-macos-aarch64.tar.gz"
sha256 "$sum_a"
sha256 "$sum_b"
an @ sign alone and @OTHER@ stay
EOF
    run "$here/render.sh" "$dir/template" "$dir/output" 0.1.0-rc.1 \
        "macos-aarch64=$sum_a" "linux-x86_64=$sum_b"
    want 0 "render a template" || return 1
    if ! cmp -s "$dir/expected" "$dir/output"; then
        why="render a template: the output differs: $(diff "$dir/expected" "$dir/output" | tr '\n' ' ')"
        return 1
    fi
    if ! cmp -s "$dir/template.before" "$dir/template"; then
        why="render a template: the template changed"
        return 1
    fi
    if [ -e "$dir/output.tmp" ]; then
        why="render a template: the temporary file output.tmp is left"
        return 1
    fi
}

render_refuses_the_template_as_output() {
    write_template
    ln -s template "$dir/link" || { why="cannot make the link"; return 1; }
    for output in "$dir/template" "$dir/link"; do
        run "$here/render.sh" "$dir/template" "$output" 0.1.0 \
            "macos-aarch64=$sum_a" "linux-x86_64=$sum_b"
        want 2 "output $output" &&
            has_err "is the template" "output $output" || return 1
        if ! cmp -s "$dir/template.before" "$dir/template"; then
            why="output $output: the template changed"
            return 1
        fi
    done
}

render_refuses_a_name_given_twice() {
    write_template
    run "$here/render.sh" "$dir/template" "$dir/output" 0.1.0 \
        "macos-aarch64=$sum_a" "linux-x86_64=$sum_b" "macos-aarch64=$sum_b"
    want 2 "a name given twice" &&
        has_err "the name macos-aarch64 is given twice" "a name given twice" || return 1
    if [ -e "$dir/output" ]; then
        why="a name given twice: the script wrote the output"
        return 1
    fi
}

# The temporary path <output>.tmp exists before the write. It is the
# template, another file, or a link to no file. The script must
# change none of them and write no output.
render_refuses_an_existing_temporary_path() {
    write_template
    cp "$dir/template" "$dir/rendered.tmp"
    run "$here/render.sh" "$dir/rendered.tmp" "$dir/rendered" 0.1.0 \
        "macos-aarch64=$sum_a" "linux-x86_64=$sum_b"
    want 2 "the template as the temporary path" &&
        has_err "the temporary path $dir/rendered.tmp exists" "the template as the temporary path" || return 1
    if ! cmp -s "$dir/template.before" "$dir/rendered.tmp" || [ -e "$dir/rendered" ]; then
        why="the template as the temporary path: the template changed, or the script wrote the output"
        return 1
    fi
    printf 'keep\n' >"$dir/output.tmp"
    ln -s absent "$dir/link.tmp" || { why="cannot make the link"; return 1; }
    for output in "$dir/output" "$dir/link"; do
        run "$here/render.sh" "$dir/template" "$output" 0.1.0 \
            "macos-aarch64=$sum_a" "linux-x86_64=$sum_b"
        want 2 "the path $output.tmp" &&
            has_err "the temporary path $output.tmp exists" "the path $output.tmp" || return 1
        if [ -e "$output" ]; then
            why="the path $output.tmp: the script wrote the output"
            return 1
        fi
    done
    if [ "$(cat "$dir/output.tmp")" != keep ] || [ ! -L "$dir/link.tmp" ]; then
        why="an existing temporary path changed"
        return 1
    fi
}

a_template_with_no_placeholder_fails() {
    printf 'no placeholder here\n@VERSION\nVERSION@\n' >"$dir/template"
    run "$here/render.sh" "$dir/template" "$dir/output" 0.1.0
    want 1 "a template with no placeholder" &&
        has_err "holds no placeholder" "a template with no placeholder" || return 1
    if [ -e "$dir/output" ]; then
        why="a template with no placeholder: the script wrote the output"
        return 1
    fi
}

a_checksum_with_no_placeholder_fails() {
    write_template
    run "$here/render.sh" "$dir/template" "$dir/output" 0.1.0 \
        "macos-aarch64=$sum_a" "linux-x86_64=$sum_b" "linux-armv7=$sum_a"
    want 1 "a name with no placeholder" &&
        has_err "@SHA256_linux-armv7@" "a name with no placeholder" || return 1
    if [ -e "$dir/output" ]; then
        why="a name with no placeholder: the script wrote the output"
        return 1
    fi
}

a_placeholder_with_no_value_fails() {
    write_template
    run "$here/render.sh" "$dir/template" "$dir/output" 0.1.0 "macos-aarch64=$sum_a"
    want 1 "a placeholder with no value" &&
        has_err "@SHA256_linux-x86_64@" "a placeholder with no value" || return 1
    if [ -e "$dir/output" ]; then
        why="a placeholder with no value: the script wrote the output"
        return 1
    fi
}

render_usage_errors_exit_2() {
    write_template
    run "$here/render.sh"
    want 2 "no argument" && has_err "usage: render.sh" "no argument" || return 1
    run "$here/render.sh" "$dir/template" "$dir/output"
    want 2 "two arguments" && has_err "usage: render.sh" "two arguments" || return 1
    for version in v0.1.0 0.1 0.1.0-beta.1 0.1.0-rc. "0.1.0
0.1.0"; do
        run "$here/render.sh" "$dir/template" "$dir/output" "$version"
        want 2 "version '$version'" &&
            has_err "does not have the form <x>.<y>.<z>" "version '$version'" || return 1
    done
    for pair in "macos-aarch64=$(printf '%s' "$sum_a" | tr a-f A-F)" \
        "macos-aarch64=${sum_a%?}" "=$sum_a" "a.b=$sum_a" "a b=$sum_a" "macos-aarch64"; do
        run "$here/render.sh" "$dir/template" "$dir/output" 0.1.0 "$pair"
        want 2 "checksum argument '$pair'" &&
            has_err "does not have the form <name>=" "checksum argument '$pair'" || return 1
    done
    run "$here/render.sh" "$dir/absent" "$dir/output" 0.1.0
    want 2 "a missing template" && has_err "cannot read" "a missing template" || return 1
    run "$here/render.sh" "$dir/template" "$dir/no-folder/output" 0.1.0 \
        "macos-aarch64=$sum_a" "linux-x86_64=$sum_b"
    want 2 "an output in a missing folder" &&
        has_err "cannot write" "an output in a missing folder" || return 1
    if [ -e "$dir/output" ]; then
        why="usage errors: the script wrote the output"
        return 1
    fi
}

# The Homebrew formula template and four different checksum values, one
# for each archive of the formula.
formula=$root/packaging/homebrew/lptr.rb.in
f_platforms="macos-aarch64 macos-x86_64 linux-aarch64 linux-x86_64"
f_sums="1111111111111111111111111111111111111111111111111111111111111111
2222222222222222222222222222222222222222222222222222222222222222
3333333333333333333333333333333333333333333333333333333333333333
4444444444444444444444444444444444444444444444444444444444444444"

# Print the checksum of the platform $1 in the list f_sums.
f_sum_of() {
    n=0
    for platform in $f_platforms; do
        n=$((n + 1))
        if [ "$platform" = "$1" ]; then
            printf '%s\n' "$f_sums" | sed -n "${n}p"
        fi
    done
}

# Render the formula as the release workflow does, into $dir/lptr.rb. Use
# the version 0.1.0-rc.1 and the checksum of each of the four archives.
render_formula() {
    set --
    for platform in $f_platforms; do
        set -- "$@" "$platform=$(f_sum_of "$platform")"
    done
    run "$here/render.sh" "$formula" "$dir/lptr.rb" 0.1.0-rc.1 "$@"
}

# Print the lines of a block of the file $2. The block starts with the
# line $1 and ends at its "end" line with the same indent. Each line is printed
# without its leading spaces.
block_of() {
    in_block=0
    while IFS= read -r line || [ -n "$line" ]; do
        if [ "$in_block" -eq 1 ]; then
            if [ "$line" = "$block_end" ]; then
                return 0
            fi
            printf '%s\n' "${line#"${line%%[! ]*}"}"
        elif [ "$line" = "$1" ]; then
            in_block=1
            block_end="${line%%[! ]*}end"
        fi
    done <"$2"
}

# Each archive address of the rendered formula is followed by the
# checksum of that archive. The version line holds the version.
the_formula_gets_the_version_and_four_checksums() {
    render_formula
    want 0 "render the formula" || return 1
    if [ "$(grep -c -x -e '  version "0.1.0-rc.1"' "$dir/lptr.rb")" -ne 1 ]; then
        why="the formula has no one line version \"0.1.0-rc.1\""
        return 1
    fi
    for platform in $f_platforms; do
        url_line="url \"https://github.com/LoopTier/looptier-core/releases/download/v0.1.0-rc.1/lptr-0.1.0-rc.1-$platform.tar.gz\""
        sum_line="sha256 \"$(f_sum_of "$platform")\""
        found=0
        previous=
        while IFS= read -r line; do
            line=${line#"${line%%[! ]*}"}
            if [ "$previous" = "$url_line" ] && [ "$line" = "$sum_line" ]; then
                found=$((found + 1))
            fi
            previous=$line
        done <"$dir/lptr.rb"
        if [ "$found" -ne 1 ]; then
            why="$platform: the formula has $found address lines with the checksum line after it, not one"
            return 1
        fi
    done
    for kind in url sha256; do
        count=$(grep -c -e "^ *$kind \"" "$dir/lptr.rb")
        if [ "$count" -ne 4 ]; then
            why="the formula has $count $kind lines, not 4"
            return 1
        fi
    done
}

# Each archive address sits in the on-block of its system and processor.
# On Linux, the ARM archive also needs a 64-bit processor. The reader
# prints each address with the open blocks above it. A block opens with an
# "on_<name> do" or "if" line, and it closes at the "end" line with the
# same indent. An address outside each block prints an empty path.
the_formula_selects_the_archive_of_each_platform() {
    render_formula
    want 0 "render the formula" || return 1
    awk '
        { match($0, /^ */); indent = RLENGTH; text = substr($0, indent + 1) }
        text ~ /^on_[a-z]+ do$/ || text ~ /^if / { open[indent] = text; next }
        text == "end" { delete open[indent]; next }
        text ~ /^url / {
            path = ""
            for (i = 0; i < indent; i++) {
                if (i in open) { path = path (path == "" ? "" : " > ") open[i] }
            }
            sub(/^.*lptr-0[.]1[.]0-rc[.]1-/, "", text)
            sub(/[.]tar[.]gz"$/, "", text)
            print path ": " text
        }
    ' "$dir/lptr.rb" >"$dir/selected"
    cat >"$dir/expected" <<'EOF'
on_macos do > on_arm do: macos-aarch64
on_macos do > on_intel do: macos-x86_64
on_linux do > on_arm do > if Hardware::CPU.is_64_bit?: linux-aarch64
on_linux do > on_intel do: linux-x86_64
EOF
    if ! cmp -s "$dir/expected" "$dir/selected"; then
        why="the archives of the conditions differ: $(diff "$dir/expected" "$dir/selected" | tr '\n' ' ')"
        return 1
    fi
}

# The rendered formula holds no "@". Each of the four checksums is needed,
# and the armv7 archive has no place in the formula.
the_rendered_formula_holds_no_placeholder() {
    render_formula
    want 0 "render the formula" || return 1
    if grep -n -e '@' "$dir/lptr.rb" >"$dir/at-lines"; then
        why="the rendered formula keeps an @: $(tr '\n' ' ' <"$dir/at-lines")"
        return 1
    fi
    for missing in $f_platforms; do
        set --
        for platform in $f_platforms; do
            if [ "$platform" != "$missing" ]; then
                set -- "$@" "$platform=$(f_sum_of "$platform")"
            fi
        done
        rm -f "$dir/short.rb"
        run "$here/render.sh" "$formula" "$dir/short.rb" 0.1.0 "$@"
        want 1 "no checksum of $missing" &&
            has_err "@SHA256_$missing@" "no checksum of $missing" || return 1
    done
    run "$here/render.sh" "$formula" "$dir/armv7.rb" 0.1.0 \
        "linux-armv7=$(f_sum_of macos-aarch64)"
    want 1 "the armv7 checksum" &&
        has_err "has no placeholder @SHA256_linux-armv7@" "the armv7 checksum"
}

# No service block and no step after the install.
the_formula_has_no_service_block_and_no_step_after_the_install() {
    if grep -n -E -e '^[[:space:]]*service([[:space:]]|$)' -e 'post_?install' "$formula" >"$dir/lines"; then
        why="the template holds: $(tr '\n' ' ' <"$dir/lines")"
        return 1
    fi
    for word in install caveats; do
        if [ "$(grep -c -x -e "  def $word" "$formula")" -ne 1 ]; then
            why="the template has no one line \"def $word\""
            return 1
        fi
    done
    if [ "$(grep -c -E -e '^  def ' "$formula")" -ne 2 ]; then
        why="the template has other methods than install and caveats: $(grep -E -e '^  def ' "$formula" | tr '\n' ' ')"
        return 1
    fi
}

the_formula_caveat_names_the_three_commands() {
    block_of "  def caveats" "$formula" >"$dir/caveats"
    for command in "lptr service install" "lptr service upgrade" "lptr service uninstall"; do
        if ! grep -F -x -q -e "$command" "$dir/caveats"; then
            why="the caveat has no line \"$command\": $(tr '\n' ' ' <"$dir/caveats")"
            return 1
        fi
    done
    if ! grep -F -q -e '"brew uninstall lptr"' "$dir/caveats"; then
        why="the caveat does not name brew uninstall lptr"
        return 1
    fi
}

# The install block copies the five members of the archive.
the_formula_installs_the_files_of_the_archive() {
    block_of "  def install" "$formula" >"$dir/install"
    cat >"$dir/expected" <<'EOF'
bin.install "lptr"
bash_completion.install "completions/lptr.bash"
zsh_completion.install "completions/_lptr"
fish_completion.install "completions/lptr.fish"
man1.install "lptr.1"
EOF
    if ! cmp -s "$dir/expected" "$dir/install"; then
        why="the install block differs: $(diff "$dir/expected" "$dir/install" | tr '\n' ' ')"
        return 1
    fi
}

the_formula_test_runs_the_version_command() {
    render_formula
    want 0 "render the formula" || return 1
    block_of "  test do" "$dir/lptr.rb" >"$dir/test"
    printf '%s\n' 'assert_match "lptr 0.1.0-rc.1+", shell_output("#{bin}/lptr --version")' >"$dir/expected"
    if ! cmp -s "$dir/expected" "$dir/test"; then
        why="the test block differs: $(diff "$dir/expected" "$dir/test" | tr '\n' ' ')"
        return 1
    fi
}

# A syntax check of the rendered formula. It needs ruby and installs
# nothing.
the_rendered_formula_is_ruby() {
    if ! command -v ruby >/dev/null 2>&1; then
        skip_because "ruby is not on this host"
        return 0
    fi
    render_formula
    want 0 "render the formula" || return 1
    run ruby -c "$dir/lptr.rb"
    want 0 "ruby -c"
}

# The readers of the workflow file are awk programs. They read this YAML
# form only:
#   - "on:" and "jobs:" stand alone on their line at column 1;
#   - the key of a line is the text before its first colon. It has no
#     quotes, no "- " in front, and no spaces at its ends;
#   - in the jobs block, each line with fewer than 4 spaces before it is
#     a job name. A job name line has 2 spaces, letters, digits, "_", or
#     "-", and a colon with no text after it;
#   - a key of a job has 4 spaces before it. Each line below it with
#     more spaces belongs to that key;
#   - "needs:" holds one job, a list in brackets, or one "- <job>" line
#     with 6 spaces before it for each job;
#   - a "uses" key holds one value, then a comment or nothing;
#   - a "run" key starts a block. The block is its line and each line
#     below it with more spaces before it than the key.
# An empty line counts for no rule. A comment line counts for two rules
# only. A "uses" key in it fails the pin test. A comment line inside a
# "run" block counts for the download test.
# A line of another form fails a test. The reader then finds no key, no
# job check, or a line of another form. Or a job does not need check.
# No reader reads the flow form. So a line of the jobs block fails the
# jobs test when its text after an optional "- " starts with "{" or "[".
# A shell line of a run block with that start fails the test too.
# These known forms are exceptions. They can pass a test that they
# should fail:
#   - a second on: block, because the on: reader reads the first one only;
#   - a branch name of 40 hex digits, which the pin reader takes as a
#     commit;
#   - a YAML alias, such as "if: *name", and a "?" key, because no
#     reader reads them.
workflow=$root/.github/workflows/release.yml

# The on: block has one key "push" with one key "tags", and only the tag
# pattern v*.
read_on_block() {
    keys=$(awk '
        /^on:[[:space:]]*$/ { in_on = 1; next }
        in_on && /^[^[:space:]#]/ { exit }
        in_on && /^[[:space:]]+[^[:space:]#-]/ {
            key = $0
            sub(/^[[:space:]]+/, "", key)
            sub(/:.*$/, "", key)
            gsub(/["'\'']/, "", key)
            sub(/[[:space:]]+$/, "", key)
            print key
        }
    ' "$1")
    patterns=$(awk '
        /^on:[[:space:]]*$/ { in_on = 1; next }
        in_on && /^[^[:space:]#]/ { exit }
        in_on && /^[[:space:]]+-[[:space:]]/ { item = $2; gsub(/["'\'']/, "", item); print item }
    ' "$1")
    if [ "$keys" != "push
tags" ]; then
        why="$1: the keys of the on: block are not push and tags only: $(printf '%s' "$keys" | tr '\n' ' ')"
        return 1
    fi
    if [ "$patterns" != "v*" ]; then
        why="$1: the tag patterns are not v* only: $(printf '%s' "$patterns" | tr '\n' ' ')"
        return 1
    fi
}

# Each job other than check needs check, directly or through a job that
# does. No job runs after a failed check. No job-level "if:" calls a
# status function, in any letter case. No line of job check has the key
# "continue-on-error". The status functions are always(), cancelled(),
# failure(), and success(). GitHub adds no "success() &&" to an "if:"
# that calls one of them. So "!success()" also lets a job run after a
# failed check. awk prints each line of another job form or in flow form
# and exits 4. It prints each line that breaks the gate and exits 5.
# Else it prints the name of each other job.
read_needs() {
    others=$(awk '
        function key_of(line,    k) {
            k = line
            sub(/^[[:space:]]*(-[[:space:]]+)?/, "", k)
            if (k !~ /:/) {
                return ""
            }
            sub(/:.*$/, "", k)
            gsub(/["'\'']/, "", k)
            sub(/[[:space:]]+$/, "", k)
            return k
        }
        /^jobs:[[:space:]]*$/ { in_jobs = 1; next }
        in_jobs && /^[^[:space:]#]/ { in_jobs = 0 }
        !in_jobs || /^[[:space:]]*(#|$)/ { next }
        { indent = match($0, /[^ ]/) - 1; key = key_of($0) }
        {
            text = $0
            sub(/^[[:space:]]*(-[[:space:]]+)?/, "", text)
        }
        text ~ /^[[{]/ {
            bad[++bads] = FNR ": " $0
            next
        }
        indent < 4 {
            in_needs = 0
            in_if = 0
            if ($0 !~ /^  [A-Za-z0-9_-]+:[[:space:]]*$/) {
                bad[++bads] = FNR ": " $0
                job = ""
                next
            }
            job = $1
            sub(/:$/, "", job)
            jobs[++count] = job
            next
        }
        indent == 4 { in_needs = 0; in_if = (key == "if") }
        in_if && tolower($0) ~ /(always|cancelled|failure|success)[[:space:]]*\(/ { gate[++gates] = FNR ": " $0 }
        job == "check" && key == "continue-on-error" { gate[++gates] = FNR ": " $0 }
        /^    needs:/ {
            value = $0
            sub(/^    needs:[[:space:]]*/, "", value)
            if (value == "") {
                in_needs = 1
                next
            }
            gsub(/\[/, " ", value)
            gsub(/\]/, " ", value)
            gsub(/[,"'\'']/, " ", value)
            n = split(value, part, " ")
            for (i = 1; i <= n; i++) {
                from[++edges] = job
                to[edges] = part[i]
            }
            next
        }
        in_needs && /^      - / {
            value = $0
            sub(/^      - /, "", value)
            gsub(/["'\''[:space:]]/, "", value)
            from[++edges] = job
            to[edges] = value
            next
        }
        { in_needs = 0 }
        END {
            if (bads > 0) {
                for (i = 1; i <= bads; i++) {
                    print bad[i]
                }
                exit 4
            }
            if (gates > 0) {
                for (i = 1; i <= gates; i++) {
                    print gate[i]
                }
                exit 5
            }
            reach["check"] = 1
            changed = 1
            while (changed) {
                changed = 0
                for (k = 1; k <= edges; k++) {
                    if (!(from[k] in reach) && (to[k] in reach)) {
                        reach[from[k]] = 1
                        changed = 1
                    }
                }
            }
            found = 0
            for (j = 1; j <= count; j++) {
                if (jobs[j] == "check") {
                    found = 1
                } else if (!(jobs[j] in reach)) {
                    print jobs[j]
                }
            }
            exit found ? 0 : 3
        }
    ' "$1")
    case $? in
        0) ;;
        3)
            why="$1: the reader finds no job check"
            return 1
            ;;
        4)
            why="$1: these lines of the jobs block are not a job name, or they are in flow form: $(printf '%s' "$others" | tr '\n' ' ')"
            return 1
            ;;
        5)
            why="$1: these lines let a job run after a failed check: $(printf '%s' "$others" | tr '\n' ' ')"
            return 1
            ;;
        *)
            why="$1: the reader of the jobs block fails"
            return 1
            ;;
    esac
    if [ -n "$others" ]; then
        why="$1: these jobs do not need check: $(printf '%s' "$others" | tr '\n' ' ')"
        return 1
    fi
}

# Each "uses" value of an outside action ends in "@" and 40 hex digits.
# The key can have quotes and a space before its colon. A value that
# starts with "./" is a local action. awk prints each line of another
# form.
read_pins() {
    unpinned=$(awk '
        /uses["'\'']?[[:space:]]*:/ {
            if ($0 !~ /^[[:space:]]*(-[[:space:]]+)?["'\'']?uses["'\'']?[[:space:]]*:[[:space:]]+[^[:space:]#]+([[:space:]]+#.*)?$/) {
                print FNR ": " $0
                next
            }
            value = $0
            sub(/^[[:space:]]*(-[[:space:]]+)?["'\'']?uses["'\'']?[[:space:]]*:[[:space:]]+/, "", value)
            sub(/[[:space:]].*$/, "", value)
            gsub(/["'\'']/, "", value)
            if (value ~ /^\.\//) {
                next
            }
            at = index(value, "@")
            pin = substr(value, at + 1)
            if (at == 0 || length(pin) != 40 || pin ~ /[^0-9a-f]/) {
                print FNR ": " $0
            }
        }
    ' "$1")
    if [ -n "$unpinned" ]; then
        why="$1: these uses lines have no commit pin: $(printf '%s' "$unpinned" | tr '\n' ' ')"
        return 1
    fi
}

# Each "run" block that fetches a file with curl or wget also checks a
# SHA-256 in the same block. The check is a sha256sum line or a
# "shasum -a 256" line with -c or --check. The reader does not check the
# order of the lines. It also does not see these forms, so they pass:
#   - a download by another tool than curl or wget, such as gh or git;
#   - a download in a script that the run block calls;
#   - a check of another file than the download;
#   - a check whose result the block ignores, such as "|| true";
#   - a check in a shell comment line.
# awk prints the first line of each block that fetches a file and has no
# check.
read_downloads() {
    unchecked=$(awk '
        function end_block() {
            if (in_run && fetch && !checked) {
                print start
            }
            in_run = 0
        }
        { indent = match($0, /[^ ]/) - 1 }
        in_run && /^[[:space:]]*$/ { next }
        in_run && /^[[:space:]]*#/ && indent <= key_indent { next }
        in_run && indent <= key_indent { end_block() }
        /^[[:space:]]*(-[[:space:]]+)?["'\'']?run["'\'']?[[:space:]]*:/ {
            end_block()
            in_run = 1
            start = FNR ": " $0
            fetch = 0
            checked = 0
            key = $0
            sub(/^[[:space:]]*(-[[:space:]]+)?/, "", key)
            key_indent = length($0) - length(key)
        }
        in_run && /(^|[^[:alnum:]_-])(curl|wget)([^[:alnum:]_-]|$)/ { fetch = 1 }
        in_run && /(sha256sum|shasum[[:space:]]+-a[[:space:]]+256)[[:space:]].*(-c|--check)([[:space:]]|$)/ { checked = 1 }
        END { end_block() }
    ' "$1")
    if [ -n "$unchecked" ]; then
        why="$1: these run blocks fetch a file and check no SHA-256: $(printf '%s' "$unchecked" | tr '\n' ' ')"
        return 1
    fi
}

# Print "<target> <value>" for each matrix entry of the job $2 of the file
# $1, and "runs-on <value>" for the job. <value> is the value of the key
# $3 of the entry. The lines are in byte order. An entry starts at a line
# "- <key>:" below "include:" of the job. The first such line sets the
# indent of the list, and a deeper "- " line starts no entry. The keys of
# an entry can come in any order. awk takes the two keys only at the
# indent of the first key of the entry. So a key of a nested mapping does
# not count. A matrix outside "include:" is not read.
matrix_pairs() {
    awk -v want_job="$2" -v want_key="$3" '
        function key_of(line,    k) {
            k = line
            sub(/^[[:space:]]*(-[[:space:]]+)?/, "", k)
            sub(/:.*$/, "", k)
            gsub(/["'\'']/, "", k)
            sub(/[[:space:]]+$/, "", k)
            return k
        }
        function value_of(line,    v) {
            v = line
            sub(/^[^:]*:[[:space:]]*/, "", v)
            sub(/[[:space:]]+#.*$/, "", v)
            gsub(/["'\'']/, "", v)
            sub(/[[:space:]]+$/, "", v)
            return v
        }
        function flush() {
            if (entry) {
                print target " " value
            }
            entry = 0
            target = ""
            value = ""
        }
        /^[[:space:]]*(#|$)/ { next }
        { indent = match($0, /[^ ]/) - 1 }
        indent == 0 { flush(); in_jobs = ($0 ~ /^jobs:/); in_include = 0; job = ""; next }
        in_jobs && indent == 2 { flush(); in_include = 0; job = key_of($0); next }
        job != want_job { next }
        indent == 4 && key_of($0) == "runs-on" { print "runs-on " value_of($0) }
        in_include && indent <= include_indent { flush(); in_include = 0 }
        key_of($0) == "include" { in_include = 1; include_indent = indent; dash_indent = -1; next }
        !in_include { next }
        {
            key_at = indent
            if ($0 ~ /^[[:space:]]*-[[:space:]]/) {
                rest = $0
                sub(/^[[:space:]]*-[[:space:]]+/, "", rest)
                key_at = length($0) - length(rest)
                if (dash_indent < 0) {
                    dash_indent = indent
                }
                if (indent == dash_indent) {
                    flush()
                    entry = 1
                    entry_key = key_at
                }
            }
        }
        entry && key_at == entry_key && key_of($0) == "target" { target = value_of($0) }
        entry && key_at == entry_key && key_of($0) == want_key { value = value_of($0) }
        END { flush() }
    ' "$1" | LC_ALL=C sort
}

# The build matrix names the five targets, each with its runner. The
# build job runs on the runner of its entry.
read_targets() {
    pairs=$(matrix_pairs "$1" build runner)
    # The text ${{ matrix.runner }} is a workflow expression. The shell
    # must not expand it, so it stays in single quotes.
    # shellcheck disable=SC2016
    expected='aarch64-apple-darwin macos-26
aarch64-unknown-linux-gnu ubuntu-22.04-arm
armv7-unknown-linux-gnueabihf ubuntu-22.04
runs-on ${{ matrix.runner }}
x86_64-apple-darwin macos-15-intel
x86_64-unknown-linux-gnu ubuntu-22.04'
    if [ "$pairs" != "$expected" ]; then
        why="$1: the build targets and runners are: $(printf '%s' "$pairs" | tr '\n' ';')"
        return 1
    fi
}

# Only the jobs sign-macos and update-tap name a secret. The job
# sign-macos names the five signing secrets, each one time, and each in
# the "env:" block of a step:
#   <NAME>: ${{ secrets.<NAME> }}
# with 10 spaces before it, below "env:" with 8 spaces. The two
# certificate secrets are in the step that runs "sign-macos.sh keychain".
# The three notary secrets are in the step that runs "sign-macos.sh
# notarize". The workflow names TAP_DEPLOY_KEY one time, in the job
# update-tap, in this line:
#   ssh-key: ${{ secrets.TAP_DEPLOY_KEY }}
# The line has 10 spaces before it, below "with:" with 8 spaces. Its step uses actions/checkout with a commit pin and has
# "repository: LoopTier/homebrew-tap". No line of a run block names a
# secret. No job passes
# "secrets: inherit". Only the job release names the token of the run,
# in any letter case. The reader sees three forms of the token:
# "github.token", "GITHUB_TOKEN", and the index form "github['token']"
# with either quote. awk prints each line that breaks one of these
# rules, and each signing secret that is not named one time. A job name
# is a line with 2 spaces in the jobs block. The reader does not see
# other forms of the expression, such as "toJSON(github)" or an index
# that a function builds. It also does not see a script that a step
# calls and that reads a secret or the token.
read_secrets() {
    found=$(awk '
        BEGIN {
            n = split("MACOS_CERTIFICATE_P12 MACOS_CERTIFICATE_PASSWORD NOTARY_KEY_P8 NOTARY_KEY_ID NOTARY_ISSUER_ID", signing, " ")
            for (i = 1; i <= n; i++) {
                wanted[signing[i]] = 1
                use[signing[i]] = (i <= 2) ? "keychain" : "notarize"
            }
        }
        /^[[:space:]]*(#|$)/ { next }
        { indent = match($0, /[^ ]/) - 1 }
        in_run && indent <= run_indent { in_run = 0 }
        in_env && indent <= 8 { in_env = 0 }
        in_with && indent <= 8 { in_with = 0 }
        indent == 0 { in_jobs = ($0 ~ /^jobs:/); job = "" }
        indent == 2 && in_jobs {
            job = $0
            sub(/^[[:space:]]*/, "", job)
            sub(/:.*$/, "", job)
            gsub(/["'\'']/, "", job)
            sub(/[[:space:]]+$/, "", job)
            in_steps = 0
        }
        indent == 4 { in_steps = ($0 ~ /^    steps:[[:space:]]*$/) }
        job == "sign-macos" && in_steps && /^      -[[:space:]]/ { step++ }
        job == "update-tap" && in_steps && /^      -[[:space:]]/ { tap_step++ }
        !in_run && /^[[:space:]]*(-[[:space:]]+)?["'\'']?run["'\'']?[[:space:]]*:/ {
            in_run = 1
            key = $0
            sub(/^[[:space:]]*(-[[:space:]]+)?/, "", key)
            run_indent = length($0) - length(key)
        }
        in_run && job == "sign-macos" && /sign-macos\.sh[[:space:]]+keychain([[:space:]]|$)/ { kind[step] = kind[step] " keychain" }
        in_run && job == "sign-macos" && /sign-macos\.sh[[:space:]]+notarize([[:space:]]|$)/ { kind[step] = kind[step] " notarize" }
        !in_run && job == "sign-macos" && $0 ~ /^        env:[[:space:]]*$/ { in_env = 1; next }
        !in_run && job == "update-tap" && in_steps && $0 ~ /^        with:[[:space:]]*$/ { in_with = 1; next }
        !in_run && job == "update-tap" && in_steps && /^      [- ] uses:[[:space:]]/ {
            value = $0
            sub(/^[^:]*:[[:space:]]*/, "", value)
            sub(/[[:space:]].*$/, "", value)
            tap_uses[tap_step] = value
        }
        !in_run && in_with && /^          repository:[[:space:]]/ {
            value = $0
            sub(/^[^:]*:[[:space:]]*/, "", value)
            sub(/[[:space:]]+$/, "", value)
            tap_repo[tap_step] = value
        }
        /TAP_DEPLOY_KEY/ {
            if (!in_run && in_with && $0 ~ /^          ssh-key: \$\{\{ secrets\.TAP_DEPLOY_KEY \}\}$/) {
                tap_keys++
                key_step = tap_step
                next
            }
            print FNR ": " $0
            next
        }
        /(^|[^[:alnum:]_-])secrets([^[:alnum:]_-]|$)/ {
            line = $0
            if (!in_run && in_env && job == "sign-macos" &&
                match(line, /^          [A-Z0-9_]+: \$\{\{ secrets\.[A-Z0-9_]+ \}\}$/)) {
                name = line
                sub(/^ +/, "", name)
                sub(/:.*$/, "", name)
                ref = line
                sub(/^.*secrets\./, "", ref)
                sub(/ .*$/, "", ref)
                if (name == ref && (name in wanted)) {
                    seen[name]++
                    secret_step[name] = step
                    next
                }
            }
            print FNR ": " $0
            next
        }
        job == "release" { next }
        {
            line = tolower($0)
            if (line ~ /(^|[^[:alnum:]_.])github\.token([^[:alnum:]_]|$)/ ||
                line ~ /(^|[^[:alnum:]_.])github[[:space:]]*\[[[:space:]]*["'\'']token["'\''][[:space:]]*\]/ ||
                line ~ /(^|[^[:alnum:]_])github_token([^[:alnum:]_]|$)/) {
                print FNR ": " $0
            }
        }
        END {
            pin = "actions/checkout@"
            if (tap_keys != 1) {
                print "the job update-tap names TAP_DEPLOY_KEY in an ssh-key input " tap_keys + 0 " times, not 1 time"
            } else if (tap_repo[key_step] != "LoopTier/homebrew-tap" || index(tap_uses[key_step], pin) != 1 ||
                tap_uses[key_step] !~ /@[0-9a-f]+$/ || length(tap_uses[key_step]) != length(pin) + 40) {
                print "the ssh-key line is in the step " key_step " of update-tap, which is not the pinned checkout of LoopTier/homebrew-tap"
            }
            for (i = 1; i <= n; i++) {
                if (seen[signing[i]] != 1) {
                    print "the env blocks of the steps of sign-macos name the secret " signing[i] " " seen[signing[i]] + 0 " times, not 1 time"
                } else if (kind[secret_step[signing[i]]] != " " use[signing[i]]) {
                    print "the secret " signing[i] " is in the step " secret_step[signing[i]] ", which does not run only sign-macos.sh " use[signing[i]]
                }
            }
        }
    ' "$1")
    if [ -n "$found" ]; then
        why="$1: these lines name a secret or the token in a wrong place: $(printf '%s' "$found" | tr '\n' ' ')"
        return 1
    fi
}

# The top level has the permission "contents: read" only. The job attest
# has exactly the three permissions of the attestation. The job release
# has exactly "contents: write". No other job has a permission with the
# value write or write-all. awk prints "<owner> <key> <value>" for each
# permission. The owner of the top level is "top". A value on the key
# line gives "<owner> = <value>".
read_permissions() {
    perms=$(awk '
        function key_of(line,    k) {
            k = line
            sub(/^[[:space:]]*/, "", k)
            sub(/:.*$/, "", k)
            gsub(/["'\'']/, "", k)
            sub(/[[:space:]]+$/, "", k)
            return k
        }
        function value_of(line,    v) {
            v = line
            sub(/^[^:]*:[[:space:]]*/, "", v)
            sub(/[[:space:]]+#.*$/, "", v)
            gsub(/["'\'']/, "", v)
            sub(/[[:space:]]+$/, "", v)
            return v
        }
        /^[[:space:]]*(#|$)/ { next }
        { indent = match($0, /[^ ]/) - 1 }
        in_perm && indent > perm_indent { print owner " " key_of($0) " " value_of($0); next }
        { in_perm = 0 }
        indent == 0 { in_jobs = ($0 ~ /^jobs:/); job = "" }
        indent == 2 && in_jobs { job = key_of($0) }
        (indent == 0 && !in_jobs) || (indent == 4 && in_jobs) {
            if (key_of($0) == "permissions") {
                owner = (indent == 0) ? "top" : job
                in_perm = 1
                perm_indent = indent
                if (value_of($0) != "") {
                    print owner " = " value_of($0)
                }
            }
        }
    ' "$1" | LC_ALL=C sort)
    top=$(printf '%s\n' "$perms" | grep '^top ')
    attest=$(printf '%s\n' "$perms" | grep '^attest ')
    release=$(printf '%s\n' "$perms" | grep '^release ')
    others=$(printf '%s\n' "$perms" | grep -v -e '^top ' -e '^attest ' -e '^release ' | grep -i 'write')
    if [ "$top" != "top contents read" ]; then
        why="$1: the top-level permissions are not contents: read only: $(printf '%s' "$top" | tr '\n' ';')"
        return 1
    fi
    if [ "$attest" != "attest artifact-metadata write
attest attestations write
attest id-token write" ]; then
        why="$1: the permissions of the job attest are: $(printf '%s' "$attest" | tr '\n' ';')"
        return 1
    fi
    if [ "$release" != "release contents write" ]; then
        why="$1: the permissions of the job release are: $(printf '%s' "$release" | tr '\n' ';')"
        return 1
    fi
    if [ -n "$others" ]; then
        why="$1: another job than attest and release has a write permission: $(printf '%s' "$others" | tr '\n' ';')"
        return 1
    fi
}

# Only the job release makes, uploads, or publishes a release, and no
# job uses an action for it. awk joins a line that ends with "\" with the
# next line. Outside the job release, it prints each line with "gh
# release", uploads.github.com, or a path "repos/<any>/releases". So it
# sees a curl call on "$GITHUB_API_URL/repos/<repository>/releases". It
# also prints a "gh api" line that holds the word "releases". It skips
# comment lines. In the job release, a "gh api" line must be the one
# read of the release list. This line gives its exact form:
#   tags=$(gh api --paginate "repos/$GH_REPO/releases?per_page=100" --jq '.[].tag_name')
# Each other "gh api" line there is printed. So a call that writes fails.
# In each job, awk prints each action whose name holds "release". A job
# name is a line with 2 spaces in the jobs block. The reader does not see
# a release by a script that a step calls. It also does not see an
# address that a shell builds from parts, such as "$url/releases".
read_release_steps() {
    # The text is a shell line of the workflow. The shell must not expand
    # it, so it stays in single quotes.
    # shellcheck disable=SC2016
    read_call='tags=$(gh api --paginate "repos/$GH_REPO/releases?per_page=100" --jq '"'"'.[].tag_name'"'"')'
    found=$(awk -v read_call="$read_call" '
        /^[[:space:]]*(#|$)/ { next }
        pending != "" {
            text = $0
            sub(/^[[:space:]]+/, "", text)
            $0 = pending " " text
            pending = ""
        }
        /\\$/ {
            pending = $0
            sub(/[[:space:]]*\\$/, "", pending)
            next
        }
        { indent = match($0, /[^ ]/) - 1 }
        indent == 0 { in_jobs = ($0 ~ /^jobs:/); job = "" }
        indent == 2 && in_jobs {
            job = $0
            sub(/^[[:space:]]*/, "", job)
            sub(/:.*$/, "", job)
            gsub(/["'\'']/, "", job)
            sub(/[[:space:]]+$/, "", job)
        }
        job != "release" && (/gh[[:space:]]+release/ || /uploads\.github\.com/ ||
            /repos\/[^[:space:]]*\/releases/ || (/gh[[:space:]]+api/ && /releases/)) {
            print FNR ": " $0
            next
        }
        job == "release" && /gh[[:space:]]+api/ {
            text = $0
            sub(/^[[:space:]]+/, "", text)
            if (text != read_call) {
                print FNR ": " $0
                next
            }
        }
        /uses["'\'']?[[:space:]]*:/ {
            value = $0
            sub(/^[^:]*:[[:space:]]*/, "", value)
            sub(/@.*$/, "", value)
            if (tolower(value) ~ /release/) {
                print FNR ": " $0
            }
        }
    ' "$1")
    if [ -n "$found" ]; then
        why="$1: these lines make or upload a release: $(printf '%s' "$found" | tr '\n' ' ')"
        return 1
    fi
}

# The run blocks of the job release, and the gates of the jobs
# sign-macos, package, attest, and release. awk joins a shell line that
# ends with "\" with the next line. It prints a line for each break of
# these rules:
#   - one "release create" text, with the word --draft;
#   - no "release delete" text;
#   - one "gh release upload" line and one "gh release edit" line;
#   - create, upload, and edit are in three steps, in this order;
#   - only the edit line holds --draft=false;
#   - no line of the jobs sign-macos, package, attest, and release has
#     the key "if" or "continue-on-error", outside a run block. The one
#     exception is "if: always()" in the cleanup step of sign-macos. That
#     step runs "security delete-keychain";
#   - the create step and the edit step each hold the line
#     '*-rc.*) set -- --prerelease --latest=false ;;' one time. No other
#     step holds it;
#   - the create line and the edit line pass "$@".
# A step starts at a "- " line with 6 spaces below "steps:" of the job.
# The reader does not see a call in a script that a step runs. For the
# upload and the edit, it does not see a gh call with another word
# between "gh" and "release".
read_release_job() {
    found=$(awk '
        function key_of(line,    k) {
            k = line
            sub(/^[[:space:]]*(-[[:space:]]+)?/, "", k)
            if (k !~ /:/) {
                return ""
            }
            sub(/:.*$/, "", k)
            gsub(/["'\'']/, "", k)
            sub(/[[:space:]]+$/, "", k)
            return k
        }
        function has_word(text, word) {
            return index(" " text " ", " " word " ") > 0
        }
        function bad(text) {
            print text
        }
        function check(text, nr) {
            if (text ~ /(^|[^[:alnum:]_-])release[[:space:]]+delete/) {
                bad(nr ": the line deletes a release")
            }
            if (text ~ /(^|[^[:alnum:]_-])release[[:space:]]+create([[:space:]]|$)/) {
                creates++
                create_step = step
                if (!has_word(text, "--draft")) {
                    bad(nr ": the create has no --draft")
                }
                if (!has_word(text, "\"$@\"")) {
                    bad(nr ": the create does not pass \"$@\"")
                }
            }
            if (text ~ /gh[[:space:]]+release[[:space:]]+upload([[:space:]]|$)/) {
                uploads++
                upload_step = step
            }
            if (text ~ /gh[[:space:]]+release[[:space:]]+edit([[:space:]]|$)/) {
                edits++
                edit_step = step
                if (!has_word(text, "--draft=false")) {
                    bad(nr ": the edit has no --draft=false")
                }
                if (!has_word(text, "\"$@\"")) {
                    bad(nr ": the edit does not pass \"$@\"")
                }
            } else if (index(text, "--draft=false") > 0) {
                bad(nr ": a line other than the edit holds --draft=false")
            }
            if (text == "*-rc.*) set -- --prerelease --latest=false ;;") {
                rc[step]++
                rcs++
            }
        }
        function shell(text, nr) {
            sub(/^[[:space:]]+/, "", text)
            sub(/[[:space:]]+$/, "", text)
            if (pending != "") {
                text = pending " " text
                nr = pending_nr
            }
            if (text ~ /\\$/) {
                sub(/[[:space:]]*\\$/, "", text)
                pending = text
                pending_nr = nr
                return
            }
            pending = ""
            if (text !~ /^#/) {
                check(text, nr)
            }
        }
        function end_run() {
            if (pending != "") {
                text = pending
                pending = ""
                check(text, pending_nr)
            }
            in_run = 0
        }
        { indent = match($0, /[^ ]/) - 1 }
        in_run && /^[[:space:]]*$/ { next }
        in_run && indent <= run_indent { end_run() }
        in_run {
            if (job == "release") {
                shell($0, FNR)
            } else if (job == "sign-macos" && $0 !~ /^[[:space:]]*#/ && $0 ~ /security[[:space:]]+delete-keychain([[:space:]]|$)/) {
                cleanup[sign_step] = 1
            }
            next
        }
        /^[[:space:]]*(#|$)/ { next }
        indent == 0 { in_jobs = ($0 ~ /^jobs:/); job = ""; next }
        in_jobs && indent == 2 { job = key_of($0); in_steps = 0; next }
        job != "sign-macos" && job != "package" && job != "attest" && job != "release" { next }
        { key = key_of($0) }
        indent == 4 { in_steps = (key == "steps") }
        job == "release" && in_steps && indent == 6 && /^      -[[:space:]]/ { step++ }
        job == "sign-macos" && in_steps && indent == 6 && /^      -[[:space:]]/ { sign_step++ }
        key == "if" || key == "continue-on-error" {
            value = $0
            sub(/^[^:]*:[[:space:]]*/, "", value)
            sub(/[[:space:]]+$/, "", value)
            if (job == "sign-macos" && in_steps && key == "if" && value == "always()") {
                always++
                always_step = sign_step
            } else {
                bad(FNR ": the job " job " has the key " key)
            }
        }
        key == "run" {
            in_run = 1
            value = $0
            sub(/^[[:space:]]*(-[[:space:]]+)?/, "", value)
            run_indent = length($0) - length(value)
            sub(/^[^:]*:[[:space:]]*/, "", value)
            if (job == "release" && value !~ /^[|>]/) {
                shell(value, FNR)
                end_run()
            }
            if (job == "sign-macos" && value ~ /security[[:space:]]+delete-keychain([[:space:]]|$)/) {
                cleanup[sign_step] = 1
            }
        }
        END {
            end_run()
            if (always != 1 || !(always_step in cleanup)) {
                bad("the job sign-macos has " always + 0 " keys \"if: always()\", not one in the cleanup step")
            }
            if (creates != 1 || uploads != 1 || edits != 1) {
                bad("the job release has " creates + 0 " create, " uploads + 0 " upload, and " edits + 0 " edit lines, not one of each")
            } else if (!(create_step < upload_step && upload_step < edit_step)) {
                bad("the steps of create, upload, and edit are " create_step ", " upload_step ", " edit_step ", not three steps in this order")
            }
            if (rcs != 2 || rc[create_step] != 1 || rc[edit_step] != 1) {
                bad("the pre-release line is not one time in the step of the create and one time in the step of the edit")
            }
        }
    ' "$1")
    if [ -n "$found" ]; then
        why="$1: the job release or a gate breaks these rules: $(printf '%s' "$found" | tr '\n' ' ')"
        return 1
    fi
}

# The job package needs the job sign-macos, and the job sign-macos needs
# the job build. awk prints each job of these two with its needs, in the
# forms of the needs reader.
read_sign_needs() {
    needs=$(awk '
        /^[[:space:]]*(#|$)/ { next }
        { indent = match($0, /[^ ]/) - 1 }
        indent == 0 { in_jobs = ($0 ~ /^jobs:/); job = ""; next }
        in_jobs && indent == 2 { job = $0; sub(/^ +/, "", job); sub(/:.*$/, "", job); in_needs = 0; next }
        job != "package" && job != "sign-macos" { next }
        indent == 4 { in_needs = 0 }
        /^    needs:/ {
            value = $0
            sub(/^    needs:[[:space:]]*/, "", value)
            if (value == "") {
                in_needs = 1
                next
            }
            gsub(/[][,"'\'']/, " ", value)
            k = split(value, part, " ")
            for (i = 1; i <= k; i++) {
                print job " " part[i]
            }
            next
        }
        in_needs && /^      - / {
            value = $0
            sub(/^      - /, "", value)
            gsub(/["'\''[:space:]]/, "", value)
            print job " " value
        }
    ' "$1")
    if ! printf '%s\n' "$needs" | grep -q -x 'package sign-macos' ||
        ! printf '%s\n' "$needs" | grep -q -x 'sign-macos build'; then
        why="$1: package does not need sign-macos, or sign-macos does not need build: $(printf '%s' "$needs" | tr '\n' ';')"
        return 1
    fi
}

# The job sign-macos runs on the Intel runner of macOS 15.
read_sign_runner() {
    runner=$(matrix_pairs "$1" sign-macos starts | grep '^runs-on ')
    if [ "$runner" != "runs-on macos-15-intel" ]; then
        why="$1: the job sign-macos has the runner line \"$runner\", not \"runs-on macos-15-intel\""
        return 1
    fi
}

# The job sign-macos has one matrix entry for each macOS target. The value
# "starts" of an entry is true only when the target has the processor of
# the runner of the job.
read_sign_starts() {
    pairs=$(matrix_pairs "$1" sign-macos starts)
    case $(printf '%s\n' "$pairs" | sed -n 's/^runs-on //p') in
        macos-15-intel) intel=true arm=false ;;
        macos-15) intel=false arm=true ;;
        *)
            why="$1: the processor of the runner of sign-macos is not known: $(printf '%s' "$pairs" | tr '\n' ';')"
            return 1
            ;;
    esac
    starts=$(printf '%s\n' "$pairs" | grep -v '^runs-on ')
    if [ "$starts" != "aarch64-apple-darwin $arm
x86_64-apple-darwin $intel" ]; then
        why="$1: the starts values of sign-macos do not agree with its runner: $(printf '%s' "$pairs" | tr '\n' ';')"
        return 1
    fi
}

# The steps of the job sign-macos. A step starts at a "- " line with 6
# spaces below "steps:" of the job. The notarize step runs
# "sign-macos.sh notarize", and the check step runs "sign-macos.sh
# check". The check step starts lptr. The cleanup step runs "security
# delete-keychain". awk prints a line for each break of these rules:
#   - the job has one notarize step, one cleanup step, and one check step;
#   - the cleanup step comes directly after the notarize step;
#   - the check step comes after the cleanup step;
#   - no line of the cleanup step or of a later step names a secret.
# The reader skips comment lines. It does not see a start of lptr in
# another form. An example is a step that runs the file by its path.
read_sign_steps() {
    found=$(awk '
        /^[[:space:]]*(#|$)/ { next }
        { indent = match($0, /[^ ]/) - 1 }
        indent == 0 { in_jobs = ($0 ~ /^jobs:/); job = ""; next }
        in_jobs && indent == 2 { job = $0; sub(/^ +/, "", job); sub(/:.*$/, "", job); in_steps = 0; next }
        job != "sign-macos" { next }
        indent == 4 { in_steps = ($0 ~ /^    steps:[[:space:]]*$/); next }
        !in_steps { next }
        /^      -[[:space:]]/ { step++ }
        /sign-macos\.sh[[:space:]]+notarize([[:space:]]|$)/ { notarizes++; notarize = step }
        /security[[:space:]]+delete-keychain([[:space:]]|$)/ { cleanups++; cleanup = step }
        /sign-macos\.sh[[:space:]]+check([[:space:]]|$)/ { checks++; check = step }
        /(^|[^[:alnum:]_-])secrets([^[:alnum:]_-]|$)/ { secret_nr[++secrets] = FNR; secret_step[secrets] = step }
        END {
            if (notarizes != 1 || cleanups != 1 || checks != 1) {
                print "the job sign-macos has " notarizes + 0 " notarize, " cleanups + 0 " cleanup, and " checks + 0 " check lines, not one of each"
                exit
            }
            if (cleanup != notarize + 1) {
                print "the cleanup step is step " cleanup ", not the step directly after the notarize step " notarize
            }
            if (check <= cleanup) {
                print "the check step " check " starts lptr before the cleanup step " cleanup
            }
            for (i = 1; i <= secrets; i++) {
                if (secret_step[i] >= cleanup) {
                    print secret_nr[i] ": the step " secret_step[i] " names a secret at or after the cleanup step " cleanup
                }
            }
        }
    ' "$1")
    if [ -n "$found" ]; then
        why="$1: the steps of the job sign-macos break these rules: $(printf '%s' "$found" | tr '\n' ' ')"
        return 1
    fi
}

# The job update-tap holds the deploy key of the tap. awk prints a line
# for each break of these rules:
#   - the jobs block has one job update-tap, with one line "needs:
#     [release]" or "needs: release";
#   - no line of the job has the key "if", "continue-on-error", or
#     "defaults", outside a run block;
#   - a step has only the keys name, uses, with, env, and run. The only env
#     key is TAG. A with or env key has no value on its line. Each line
#     below a with key is one key line, two columns to the right;
#   - each "uses" value of the job is actions/checkout or
#     actions/download-artifact;
#   - the job has one run key. Its value is one line that starts with
#     "packaging/release/update-tap.sh ". It holds no ";", "&", "|", "<",
#     ">", backquote, or "$(". So no step starts a file of the artifact;
#   - no word of a run block starts with --force or "+", or is -f;
#   - no word of a run block is --delete, -d, -D, --mirror, or --prune, or
#     starts with ":";
#   - each step has only the with keys of its action. The key step has
#     repository, ssh-key, persist-credentials, and path, and the path is
#     tap. Another checkout step has persist-credentials. The download step
#     has name and path, and the path is release-files;
#   - the workflow has no env key at the top level.
# A word loses its quotes before the compare. A step starts at each dash
# line with the dash column of the first step, also with more spaces after
# the dash. The reader skips comment lines. The rule of the key is part of
# the secrets reader.
read_tap_job() {
    found=$(awk '
        function key_of(line,    k) {
            k = line
            sub(/^[[:space:]]*(-[[:space:]]+)?/, "", k)
            if (k !~ /:/) {
                return ""
            }
            sub(/:.*$/, "", k)
            gsub(/["'\'']/, "", k)
            sub(/[[:space:]]+$/, "", k)
            return k
        }
        /^[[:space:]]*(#|$)/ { next }
        { indent = match($0, /[^ ]/) - 1 }
        in_run && indent <= run_indent { in_run = 0 }
        indent == 0 {
            if (key_of($0) == "env") {
                print FNR ": the workflow has an env key at the top level"
            }
            in_jobs = ($0 ~ /^jobs:/)
            job = ""
            next
        }
        in_jobs && indent == 2 {
            job = key_of($0)
            if (job == "update-tap") {
                jobs++
            }
            next
        }
        job != "update-tap" { next }
        in_run {
            words = $0
            print FNR ": the run value has more than one line: " $0
        }
        !in_run {
            key = key_of($0)
            value = $0
            sub(/^[^:]*:[[:space:]]*/, "", value)
            sub(/[[:space:]]+$/, "", value)
            words = ""
            # The column of the key. On a line "- key:", the key is after
            # the dash.
            rest = $0
            sub(/^[ ]*(-[ ]+)?/, "", rest)
            col = length($0) - length(rest)
        }
        !in_run && in_env && col <= env_col { in_env = 0 }
        !in_run && in_with && col <= with_col { in_with = 0 }
        !in_run && indent == 4 && $0 !~ /^[ ]*-[ ]/ { in_steps = (key == "steps") }
        !in_run && in_steps && $0 ~ /^[ ]*-[ ]/ && (step_dash == 0 || indent <= step_dash) {
            step++
            step_dash = indent
            step_col = col
        }
        !in_run && in_steps && col == step_col {
            if (key != "name" && key != "uses" && key != "with" && key != "env" && key != "run") {
                print FNR ": a step of the job update-tap has the key " key
            }
            if (key == "with") {
                in_with = 1
                with_col = col
            }
            if (key == "uses") {
                action[step] = value
            }
        }
        !in_run && (key == "with" || key == "env") && value != "" {
            print FNR ": the key " key " of the job update-tap has a value on its line: " value
        }
        !in_run && in_env && col > env_col && key != "TAG" {
            print FNR ": the job update-tap has an env key other than TAG: " $0
        }
        !in_run && key == "env" {
            in_env = 1
            env_col = col
        }
        !in_run && in_with && col > with_col {
            if (col != with_col + 2 || key == "") {
                with_bad[step] = with_bad[step] FNR ": a with line is no key line: " $0 "\n"
            } else {
                with_keys[step] = with_keys[step] " " key
                if (key == "ssh-key") {
                    key_step = step
                }
                if (key == "path") {
                    path[step] = path[step] "[" value "]"
                }
            }
        }
        !in_run && indent == 4 && key == "needs" {
            needs++
            if (value != "[release]" && value != "release") {
                print FNR ": the job update-tap needs another job than release: " value
            }
        }
        !in_run && (key == "if" || key == "continue-on-error" || key == "defaults") {
            print FNR ": the job update-tap has the key " key
        }
        !in_run && key == "uses" && value !~ /^actions\/(checkout|download-artifact)@/ {
            print FNR ": the job update-tap uses another action: " value
        }
        !in_run && key == "run" {
            runs++
            in_run = 1
            rest = $0
            sub(/^[[:space:]]*(-[[:space:]]+)?/, "", rest)
            run_indent = length($0) - length(rest)
            if (index(value, "packaging/release/update-tap.sh ") != 1 || value ~ /[;&|<>`]/ || index(value, "$(") > 0) {
                print FNR ": the run block does more than one start of update-tap.sh: " value
            }
            words = value
        }
        words != "" {
            k = split(words, w, /[[:space:]]+/)
            for (i = 1; i <= k; i++) {
                word = w[i]
                gsub(/["'\'']/, "", word)
                if (word ~ /^--force/ || word == "-f") {
                    print FNR ": a run block forces: " word
                }
                if (word ~ /^\+/) {
                    print FNR ": a run block has a forced refspec: " word
                }
                if (word == "--delete" || word == "-d" || word == "-D" || word == "--mirror" || word == "--prune" || word ~ /^:/) {
                    print FNR ": a run block deletes: " word
                }
            }
        }
        END {
            if (jobs != 1 || needs != 1) {
                print "the workflow has " jobs + 0 " jobs update-tap with " needs + 0 " needs lines, not one of each"
            }
            if (runs != 1) {
                print "the job update-tap has " runs + 0 " run keys, not 1"
            }
            # The with keys and the path of each step, by its action.
            for (s = 1; s <= step; s++) {
                printf "%s", with_bad[s]
                allowed = " "
                want_path = ""
                if (s == key_step) {
                    allowed = " repository ssh-key persist-credentials path "
                    want_path = "[tap]"
                } else if (action[s] ~ /^actions\/checkout@/) {
                    allowed = " persist-credentials "
                } else if (action[s] ~ /^actions\/download-artifact@/) {
                    allowed = " name path "
                    want_path = "[release-files]"
                }
                k = split(with_keys[s], w, " ")
                for (i = 1; i <= k; i++) {
                    if (index(allowed, " " w[i] " ") == 0) {
                        print "the step " s " of the job update-tap has the with key " w[i]
                    }
                }
                if (path[s] != want_path) {
                    print "the step " s " of the job update-tap has the path " path[s] ", not " want_path
                }
            }
        }
    ' "$1")
    if [ -n "$found" ]; then
        why="$1: the job update-tap breaks these rules: $(printf '%s' "$found" | tr '\n' ' ')"
        return 1
    fi
}

# The jobs sign-macos and update-tap read the secrets of the environment
# "release". awk prints a line for each break of these rules:
#   - each of the two jobs has one line "environment: release";
#   - no other job has the key "environment";
#   - each of the two jobs has only the keys needs, environment, strategy,
#     runs-on, timeout-minutes, permissions, and steps. So a new key of a
#     job with a secret needs a change of this reader.
# The reader skips comment lines.
read_environment() {
    found=$(awk '
        function key_of(line,    k) {
            k = line
            sub(/^[[:space:]]*(-[[:space:]]+)?/, "", k)
            if (k !~ /:/) {
                return ""
            }
            sub(/:.*$/, "", k)
            gsub(/["'\'']/, "", k)
            sub(/[[:space:]]+$/, "", k)
            return k
        }
        /^[[:space:]]*(#|$)/ { next }
        { indent = match($0, /[^ ]/) - 1 }
        indent == 0 { in_jobs = ($0 ~ /^jobs:/); job = ""; next }
        in_jobs && indent == 2 { job = key_of($0); next }
        !in_jobs || indent != 4 { next }
        {
            key = key_of($0)
            secret_job = (job == "sign-macos" || job == "update-tap")
        }
        key == "environment" {
            if (!secret_job) {
                print FNR ": the job " job " has the key environment"
            } else if ($0 != "    environment: release") {
                print FNR ": the environment of the job " job " is not release: " $0
            }
            count[job]++
        }
        secret_job && index(" needs environment strategy runs-on timeout-minutes permissions steps ", " " key " ") == 0 {
            print FNR ": the job " job " has the key " key
        }
        END {
            if (count["sign-macos"] != 1 || count["update-tap"] != 1) {
                print "the jobs sign-macos and update-tap have " count["sign-macos"] + 0 " and " count["update-tap"] + 0 " keys environment, not one each"
            }
        }
    ' "$1")
    if [ -n "$found" ]; then
        why="$1: the environment of the jobs breaks these rules: $(printf '%s' "$found" | tr '\n' ' ')"
        return 1
    fi
}

# The workspace reader of the secrets reads a subset of YAML. It cannot
# place a line with an anchor or an alias in a value place, also inside
# a quoted value. So no line other than a comment line has ": &x",
# ": *x", "- &x", or "- *x", for a name x. awk prints each such line.
read_yaml_form() {
    found=$(awk '
        /^[[:space:]]*#/ { next }
        /(:|^[ ]*-)[ ]+[&*][A-Za-z0-9_-]/ { print FNR ": " $0 }
    ' "$1")
    if [ -n "$found" ]; then
        why="$1: these lines hold an anchor or an alias form: $(printf '%s' "$found" | tr '\n' ' ')"
        return 1
    fi
}

# Write the file $dir/<name>: the good fixture, with <text> after the
# first line that matches the pattern <ERE>. awk reads the pattern from
# the environment: -v would change a backslash. With -v, GNU awk makes
# "*" of "\*", and mawk does not. The text stays with -v, which reads
# "\n" as a new line and "\\" as one backslash.
variant() {
    if ! PATTERN=$2 awk -v text="$3" '
        { print }
        !done && $0 ~ ENVIRON["PATTERN"] { print text; done = 1 }
        END { exit done ? 0 : 1 }
    ' "$testdata/workflow-good.yml" >"$dir/$1"; then
        why="the good fixture has no line $2 for the variant $1"
        return 1
    fi
}

# Write the file $dir/<name>: the good fixture, with <text> in place of
# the first line that matches the pattern <ERE>. awk gets the pattern and
# the text as in variant.
variant_replace() {
    if ! PATTERN=$2 awk -v text="$3" '
        !done && $0 ~ ENVIRON["PATTERN"] { print text; done = 1; next }
        { print }
        END { exit done ? 0 : 1 }
    ' "$testdata/workflow-good.yml" >"$dir/$1"; then
        why="the good fixture has no line $2 for the variant $1"
        return 1
    fi
}

# Write the file $dir/<name>: the good fixture with one change in the
# job <job>. The change is at the first line of the job that matches the
# pattern <ERE>. Mode after puts <text> after that line. Mode replace
# puts <text> in its place. awk gets the pattern and the text as in
# variant.
variant_in_job() {
    if ! PATTERN=$4 awk -v job="$2" -v mode="$3" -v text="$5" '
        /^  [^ ]/ { in_job = ($0 == "  " job ":") }
        !done && in_job && $0 ~ ENVIRON["PATTERN"] {
            if (mode == "after") {
                print
            }
            print text
            done = 1
            next
        }
        { print }
        END { exit done ? 0 : 1 }
    ' "$testdata/workflow-good.yml" >"$dir/$1"; then
        why="the job $2 of the good fixture has no line $4 for the variant $1"
        return 1
    fi
}

# Run one reader on the good fixture, on each bad file, and on the
# workflow file of the tree. A bad file is a path.
check_reader() {
    reader=$1
    good=$2
    shift 2
    "$reader" "$testdata/$good" || return 1
    for bad in "$@"; do
        if "$reader" "$bad"; then
            why="$reader passes the bad file ${bad##*/}"
            return 1
        fi
    done
    if [ ! -f "$workflow" ]; then
        why="the workflow file .github/workflows/release.yml is absent"
        return 1
    fi
    "$reader" "$workflow"
}

only_a_tag_starts_the_workflow() {
    variant quoted-key.yml '^on:$' '  "workflow_dispatch":' &&
        variant spaced-key.yml '^  push:$' '    branches : [main]' || return 1
    check_reader read_on_block workflow-good.yml "$testdata/workflow-branches.yml" \
        "$testdata/workflow-dispatch.yml" "$dir/quoted-key.yml" "$dir/spaced-key.yml"
}

each_upload_job_needs_the_check_job() {
    variant job-comment.yml '^jobs:$' '  upload: # uploads\n    runs-on: ubuntu-22.04\n    steps:\n      - run: true' &&
        variant job-quoted.yml '^jobs:$' '  "upload":\n    runs-on: ubuntu-22.04\n    steps:\n      - run: true' || return 1
    check_reader read_needs workflow-good.yml "$testdata/workflow-no-needs.yml" \
        "$dir/job-comment.yml" "$dir/job-quoted.yml"
}

no_job_runs_after_a_failed_check() {
    # The text ${{ ... }} is a workflow expression. The shell must not
    # expand it, so it stays in single quotes.
    # shellcheck disable=SC2016
    variant if-always.yml '^  build:$' '    if: always()' &&
        variant if-not-cancelled.yml '^  package:$' '    if: ${{ !cancelled() }}' &&
        variant if-failure.yml '^  build:$' '    if: >-\n      Failure()' &&
        variant if-not-success.yml '^  build:$' '    if: ${{ !success() }}' &&
        variant check-continue.yml '^  check:$' '    continue-on-error: true' &&
        variant check-flow-step.yml '^    steps:$' '      - {run: true, continue-on-error: true}' || return 1
    check_reader read_needs workflow-good.yml "$dir/if-always.yml" "$dir/if-not-cancelled.yml" \
        "$dir/if-failure.yml" "$dir/if-not-success.yml" "$dir/check-continue.yml" \
        "$dir/check-flow-step.yml"
}

each_download_has_a_sha256_check() {
    variant download-unchecked.yml '^    steps:$' '      - run: |\n          curl --fail --location --output tool.zip https://example.invalid/tool.zip\n          unzip tool.zip' &&
        variant download-wget.yml '^    steps:$' '      - run: wget https://example.invalid/tool.zip' || return 1
    check_reader read_downloads workflow-good.yml "$dir/download-unchecked.yml" "$dir/download-wget.yml"
}

each_outside_action_has_a_commit_pin() {
    variant uses-quoted.yml '^    steps:$' '      - "uses": actions/checkout@v7.0.1' &&
        variant uses-spaced.yml '^    steps:$' '      - uses : actions/checkout@v7.0.1' || return 1
    check_reader read_pins workflow-good.yml "$testdata/workflow-tag-pin.yml" \
        "$dir/uses-quoted.yml" "$dir/uses-spaced.yml"
}

the_build_matrix_has_the_five_targets_and_their_runners() {
    variant target-sixth.yml '^        include:$' '          - target: riscv64gc-unknown-linux-gnu\n            runner: ubuntu-22.04' &&
        variant target-runner.yml '^        include:$' '          - target: x86_64-apple-darwin\n            runner: macos-15' &&
        variant_replace target-nested.yml '^            runner: macos-15-intel$' '            runner: macos-15\n            meta:\n              runner: macos-15-intel' &&
        variant_replace target-arm.yml '^          - runner: "macos-26"$' '          - runner: "macos-15"' || return 1
    check_reader read_targets workflow-good.yml "$dir/target-sixth.yml" "$dir/target-runner.yml" \
        "$dir/target-nested.yml" "$dir/target-arm.yml"
}

only_sign_macos_reads_the_signing_secrets_and_only_release_reads_the_token() {
    # The text ${{ ... }} is a workflow expression. The shell must not
    # expand it, so it stays in single quotes.
    # shellcheck disable=SC2016
    variant secret-env.yml '^    steps:$' '      - run: printf x\n        env:\n          TOKEN: ${{ secrets.TAP_TOKEN }}' &&
        variant secret-inherit.yml '^  check:$' '    secrets: inherit' &&
        variant token-build.yml '^      - uses: ./local-action$' '      - run: printf x\n        env:\n          GH_TOKEN: ${{ github.token }}' &&
        variant token-attest.yml '^  attest:$' '    env:\n      GITHUB_TOKEN: ${{ env.TOKEN }}' &&
        variant token-index.yml '^      contents: read$' '    env:\n      GH_TOKEN: ${{ github['"'"'token'"'"'] }}' &&
        variant_replace secret-in-run.yml '^        run: packaging/release/sign-macos.sh notarize' '        run: packaging/release/sign-macos.sh notarize "${{ secrets.NOTARY_KEY_ID }}"' &&
        variant secret-job-env.yml '^  sign-macos:$' '    env:\n      NOTARY_KEY_ID: ${{ secrets.NOTARY_KEY_ID }}' &&
        variant secret-twice.yml '^          MACOS_CERTIFICATE_PASSWORD:' '          NOTARY_KEY_ID: ${{ secrets.NOTARY_KEY_ID }}' &&
        variant_replace secret-missing.yml '^          NOTARY_ISSUER_ID:' '          NOTARY_ISSUER_ID: none' &&
        variant tap-key.yml '^          NOTARY_ISSUER_ID:' '          TAP_DEPLOY_KEY: ${{ secrets.TAP_DEPLOY_KEY }}' || return 1
    # Two variants put a secret into a step that does not use it. Each
    # secret stays named one time.
    sed -e 's/MACOS_CERTIFICATE_P12/SWAP_NAME/g' -e 's/NOTARY_KEY_P8/MACOS_CERTIFICATE_P12/g' \
        -e 's/SWAP_NAME/NOTARY_KEY_P8/g' "$testdata/workflow-good.yml" >"$dir/secret-swap.yml" || return 1
    # The text ${{ ... }} is a workflow expression, so it stays in single
    # quotes.
    # shellcheck disable=SC2016
    p12_line='          MACOS_CERTIFICATE_P12: ${{ secrets.MACOS_CERTIFICATE_P12 }}'
    awk -v line="$p12_line" '
        $0 == line { next }
        { print }
        /^      - run: packaging\/release\/sign-macos\.sh check/ { print "        env:"; print line }
    ' "$testdata/workflow-good.yml" >"$dir/secret-in-check.yml" || return 1
    check_reader read_secrets workflow-good.yml "$dir/secret-env.yml" "$dir/secret-inherit.yml" \
        "$dir/token-build.yml" "$dir/token-attest.yml" "$dir/token-index.yml" "$dir/secret-in-run.yml" \
        "$dir/secret-job-env.yml" "$dir/secret-twice.yml" "$dir/secret-missing.yml" "$dir/tap-key.yml" \
        "$dir/secret-swap.yml" "$dir/secret-in-check.yml"
}

only_attest_and_release_have_a_write_permission() {
    variant perm-build.yml '^  build:$' '    permissions:\n      contents: write' &&
        variant perm-top.yml '^permissions:$' '  packages: write' &&
        variant perm-all.yml '^  check:$' '    permissions: write-all' &&
        variant perm-package.yml '^      contents: read$' '      id-token: write' &&
        variant perm-attest.yml '^      id-token: write$' '      contents: read' &&
        variant perm-release.yml '^      contents: write$' '      id-token: write' || return 1
    check_reader read_permissions workflow-good.yml "$dir/perm-build.yml" "$dir/perm-top.yml" \
        "$dir/perm-all.yml" "$dir/perm-package.yml" "$dir/perm-attest.yml" "$dir/perm-release.yml"
}

only_the_release_job_makes_a_release() {
    # The text $GH_REPO is a shell word of the workflow. The shell must
    # not expand it, so it stays in single quotes.
    # shellcheck disable=SC2016
    variant release-gh.yml '^    steps:$' '      - run: gh release upload v1.0.0 lptr.tar.gz' &&
        variant release-action.yml '^    steps:$' '      - uses: softprops/action-gh-release@0123456789abcdef0123456789abcdef01234567' &&
        variant release-api.yml '^    steps:$' '      - run: curl -X POST https://uploads.github.com/repos/o/r/releases/1/assets' &&
        variant release-gh-api.yml '^    steps:$' '      - run: gh api -X POST repos/{owner}/{repo}/releases -f tag_name=v1.0.0' &&
        variant release-in-attest.yml '^  attest:$' '    env:\n      NOTE: gh release edit v1.0.0 --draft=false' &&
        variant release-api-write.yml '^          tags=' '          gh api --method POST "repos/$GH_REPO/releases" -f tag_name="$TAG"' &&
        variant release-gh-api-split.yml '^    steps:$' '      - run: |\n          gh api --method POST \\\n            "repos/$GITHUB_REPOSITORY/releases"' &&
        variant release-curl.yml '^    steps:$' '      - run: curl -X POST "$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/releases"' &&
        variant_replace release-read-write.yml '^          tags=' '          tags=$(gh api --paginate --method POST "repos/$GH_REPO/releases?per_page=100" --jq '"'"'.[].tag_name'"'"')' ||
        return 1
    check_reader read_release_steps workflow-good.yml "$dir/release-gh.yml" "$dir/release-action.yml" \
        "$dir/release-api.yml" "$dir/release-gh-api.yml" "$dir/release-in-attest.yml" \
        "$dir/release-api-write.yml" "$dir/release-read-write.yml" "$dir/release-gh-api-split.yml" \
        "$dir/release-curl.yml"
}

the_release_job_drafts_uploads_and_publishes_in_order() {
    # The texts hold shell words of the workflow. The shell must not
    # expand them, so they stay in single quotes.
    # shellcheck disable=SC2016
    variant_replace release-no-draft.yml '^          gh release create' '          gh release create "$TAG" --notes-file text.md "$@"' &&
        variant_replace release-upload-publish.yml '^        run: gh release upload' '        run: gh release upload "$TAG" release/* --draft=false' &&
        variant_replace release-two-steps.yml '^      - name: Publish the release$' '      # The publish is in the step of the upload.' &&
        variant release-step-if.yml '^      - name: Publish the release$' '        if: always()' &&
        variant attest-continue.yml '^  attest:$' '    continue-on-error: true' &&
        variant_replace release-rc-latest.yml '^            \*-rc\.\*\)' '            *-rc.*) set -- --prerelease ;;' &&
        variant_replace release-edit-args.yml '^          gh release edit' '          gh release edit "$TAG" --draft=false' &&
        variant release-create-repo.yml '^          esac$' '          gh -R "$GH_REPO" release create "$TAG" --notes-file text.md' &&
        variant release-delete.yml '^          esac$' '          gh release delete "$TAG"' ||
        return 1
    check_reader read_release_job workflow-good.yml "$dir/release-no-draft.yml" \
        "$dir/release-upload-publish.yml" "$dir/release-two-steps.yml" "$dir/release-step-if.yml" \
        "$dir/attest-continue.yml" "$dir/release-rc-latest.yml" "$dir/release-edit-args.yml" \
        "$dir/release-create-repo.yml" "$dir/release-delete.yml"
}

no_step_of_sign_macos_or_package_skips_a_failure() {
    variant sign-notarize-continue.yml '^        run: packaging/release/sign-macos.sh notarize' '        continue-on-error: true' &&
        variant_replace sign-cleanup-success.yml '^        if: always[(][)]$' '        if: success()' &&
        variant sign-two-always.yml '^      - run: packaging/release/sign-macos.sh check' '        if: always()' &&
        variant package-if.yml '^  package:$' '    if: github.event_name == '"'"'push'"'"'' || return 1
    # The variant moves "if: always()" from the cleanup step to the check
    # step.
    awk '
        /^        if: always[(][)]$/ { next }
        { print }
        /^      - run: packaging\/release\/sign-macos\.sh check/ { print "        if: always()" }
    ' "$testdata/workflow-good.yml" >"$dir/sign-always-on-check.yml" || return 1
    check_reader read_release_job workflow-good.yml "$dir/sign-notarize-continue.yml" \
        "$dir/sign-cleanup-success.yml" "$dir/sign-two-always.yml" "$dir/package-if.yml" \
        "$dir/sign-always-on-check.yml"
}

the_package_job_needs_the_signed_files() {
    variant_replace package-no-sign.yml '^      - sign-macos$' '      - build' &&
        variant_replace sign-no-build.yml '^    needs: \[build\]$' '    needs: [check]' || return 1
    check_reader read_sign_needs workflow-good.yml "$dir/package-no-sign.yml" "$dir/sign-no-build.yml"
}

the_signing_job_runs_on_the_intel_runner() {
    variant_in_job sign-runner-arm.yml sign-macos replace '^    runs-on: ' '    runs-on: macos-15 # not macos-15-intel' &&
        variant_in_job sign-runner-latest.yml sign-macos replace '^    runs-on: ' '    runs-on: macos-latest' &&
        variant_in_job sign-runner-none.yml sign-macos replace '^    runs-on: ' '    timeout-minutes: 60' || return 1
    check_reader read_sign_runner workflow-good.yml "$dir/sign-runner-arm.yml" \
        "$dir/sign-runner-latest.yml" "$dir/sign-runner-none.yml"
}

only_the_file_of_the_signing_runner_starts() {
    variant_in_job sign-arm-starts.yml sign-macos replace '^            starts: false$' '            starts: true' &&
        variant_in_job sign-intel-no-start.yml sign-macos replace '^            starts: true$' '            starts: false' &&
        variant_in_job sign-starts-none.yml sign-macos replace '^            starts: true$' '            os: macos' &&
        variant_in_job sign-one-target.yml sign-macos replace '^          - target: aarch64-apple-darwin$' '          - target: x86_64-apple-darwin' &&
        variant_in_job sign-other-runner.yml sign-macos replace '^    runs-on: ' '    runs-on: macos-15' || return 1
    check_reader read_sign_starts workflow-good.yml "$dir/sign-arm-starts.yml" \
        "$dir/sign-intel-no-start.yml" "$dir/sign-starts-none.yml" "$dir/sign-one-target.yml" \
        "$dir/sign-other-runner.yml"
}

no_file_of_the_build_starts_while_the_job_holds_a_credential() {
    check_line='      - run: packaging/release/sign-macos.sh check signed/lptr true'
    # The variant puts the check step before the cleanup step, the order
    # of the earlier workflow.
    awk -v check="$check_line" '
        $0 == check { next }
        /^      - name: Delete the keychain/ { print check }
        { print }
    ' "$testdata/workflow-good.yml" >"$dir/sign-check-first.yml" || return 1
    # The variant puts the check step before the keychain step. The
    # cleanup still comes directly after the notarize step.
    awk -v check="$check_line" '
        $0 == check { next }
        /^      - name: Make the temporary keychain/ { print check }
        { print }
    ' "$testdata/workflow-good.yml" >"$dir/sign-check-before-keychain.yml" || return 1
    # The text ${{ ... }} is a workflow expression. The shell must not
    # expand it, so it stays in single quotes.
    # shellcheck disable=SC2016
    variant sign-secret-after.yml '^      - run: packaging/release/sign-macos.sh check' '        env:\n          NOTARY_KEY_ID: ${{ secrets.NOTARY_KEY_ID }}' &&
        variant sign-step-between.yml '^        run: packaging/release/sign-macos.sh notarize' '      - run: "true"' || return 1
    check_reader read_sign_steps workflow-good.yml "$dir/sign-check-first.yml" "$dir/sign-secret-after.yml" \
        "$dir/sign-step-between.yml" "$dir/sign-check-before-keychain.yml"
}

# The deploy key of the tap is only in the ssh-key input of the checkout
# step of the tap.
only_the_tap_checkout_step_reads_the_tap_key() {
    # The text ${{ ... }} is a workflow expression. The shell must not
    # expand it, so it stays in single quotes.
    # shellcheck disable=SC2016
    key_line='          ssh-key: ${{ secrets.TAP_DEPLOY_KEY }}'
    awk -v line="$key_line" '
        $0 == line { next }
        { print }
        /^  check:$/ { in_check = 1 }
        in_check && /^        uses: actions\/checkout@/ { print "        with:"; print line; in_check = 0 }
    ' "$testdata/workflow-good.yml" >"$dir/tap-key-other-job.yml" || return 1
    awk -v line="$key_line" '
        $0 == line { next }
        { print }
        /^          path: release-files$/ { print line }
    ' "$testdata/workflow-good.yml" >"$dir/tap-key-other-step.yml" || return 1
    # shellcheck disable=SC2016
    variant_in_job tap-key-twice.yml update-tap after '^          repository:' "$key_line" &&
        variant_in_job tap-key-in-env.yml update-tap after '^          TAG:' '          TAP_KEY: ${{ secrets.TAP_DEPLOY_KEY }}' &&
        variant_in_job tap-key-other-repo.yml update-tap replace '^          repository:' '          repository: LoopTier/looptier-core' ||
        return 1
    check_reader read_secrets workflow-good.yml "$dir/tap-key-other-job.yml" "$dir/tap-key-other-step.yml" \
        "$dir/tap-key-twice.yml" "$dir/tap-key-in-env.yml" "$dir/tap-key-other-repo.yml"
}

the_tap_job_needs_the_release_and_starts_no_file_of_an_artifact() {
    run_line=$(grep -E '^        run: packaging/release/update-tap\.sh ' "$testdata/workflow-good.yml") || {
        why="the good fixture has no run line of update-tap.sh"
        return 1
    }
    variant_in_job tap-needs.yml update-tap replace '^    needs:' '    needs: [package]' &&
        variant_in_job tap-if.yml update-tap after '^    needs:' '    if: always()' &&
        variant_in_job tap-continue.yml update-tap after '^        run: ' '        continue-on-error: true' &&
        variant_in_job tap-force.yml update-tap replace '^        run: ' "$run_line --force" &&
        variant_in_job tap-plus.yml update-tap replace '^        run: ' "$run_line +HEAD:refs/heads/trunk" &&
        variant_in_job tap-delete.yml update-tap replace '^        run: ' "$run_line --delete" &&
        variant_in_job tap-start.yml update-tap after '^          path: release-files$' '      - run: release-files/formula/lptr.rb' &&
        variant_in_job tap-action.yml update-tap after '^          path: release-files$' '      - uses: ./release-files/formula' ||
        return 1
    check_reader read_tap_job workflow-good.yml "$dir/tap-needs.yml" "$dir/tap-if.yml" "$dir/tap-continue.yml" \
        "$dir/tap-force.yml" "$dir/tap-plus.yml" "$dir/tap-delete.yml" "$dir/tap-start.yml" "$dir/tap-action.yml"
}

# The job update-tap has an allow-list of keys. A step has the keys name,
# uses, with, env, and run. The only env key is TAG. The key step has the
# with keys repository, ssh-key, persist-credentials, and path, and the
# path is tap. The run value is one line. The job has no defaults key.
the_tap_job_has_only_the_allowed_keys() {
    # The text ${{ ... }} is a workflow expression. The shell must not
    # expand it, so it stays in single quotes.
    # shellcheck disable=SC2016
    awk '
        /^  update-tap:$/ { in_job = 1 }
        in_job && /^        env:$/ {
            print "        env: { TAG: \"${{ github.ref_name }}\", BASH_ENV: release-files/formula/lptr.rb }"
            skip = 1
            next
        }
        skip && /^          TAG:/ { skip = 0; next }
        { print }
    ' "$testdata/workflow-good.yml" >"$dir/tap-env-flow.yml" || return 1
    # shellcheck disable=SC2016
    awk '
        /^      - name: Check out the tap$/ { in_tap = 1 }
        in_tap && /^        with:$/ {
            print "        with: { repository: LoopTier/homebrew-tap, ssh-key: ${{ secrets.TAP_DEPLOY_KEY }}, persist-credentials: true, path: packaging/release }"
            in_tap = 0
            skip = 1
            next
        }
        skip && /^          / { next }
        { skip = 0; print }
    ' "$testdata/workflow-good.yml" >"$dir/tap-with-flow.yml" || return 1
    variant_in_job tap-workdir.yml update-tap after '^        run: ' '        working-directory: release-files' &&
        variant_in_job tap-shell.yml update-tap after '^        run: ' '        shell: bash' &&
        variant_in_job tap-defaults.yml update-tap after '^    needs:' '    defaults:\n      run:\n        shell: bash' &&
        variant_in_job tap-defaults-flow.yml update-tap after '^    needs:' '    defaults: { run: { shell: bash } }' &&
        variant_in_job tap-bash-env.yml update-tap after '^          TAG:' '          BASH_ENV: release-files/formula/lptr.rb' &&
        variant_in_job tap-job-env.yml update-tap after '^    needs:' '    env:\n      BASH_ENV: release-files/formula/lptr.rb' &&
        variant_in_job tap-run-line.yml update-tap after '^        run: ' '          ; release-files/x' &&
        variant_in_job tap-path.yml update-tap replace '^          path: tap$' '          path: packaging/release' &&
        variant_in_job tap-ssh-strict.yml update-tap after '^          path: tap$' '          ssh-strict: false' ||
        return 1
    check_reader read_tap_job workflow-good.yml "$dir/tap-workdir.yml" "$dir/tap-shell.yml" "$dir/tap-defaults.yml" \
        "$dir/tap-defaults-flow.yml" "$dir/tap-bash-env.yml" "$dir/tap-job-env.yml" "$dir/tap-env-flow.yml" \
        "$dir/tap-run-line.yml" "$dir/tap-path.yml" "$dir/tap-ssh-strict.yml" "$dir/tap-with-flow.yml"
}

# Each step of the job update-tap has only the with keys of its action.
# The download path is release-files.
each_step_of_the_tap_job_has_only_the_with_keys_of_its_action() {
    variant_in_job tap-tree-with.yml update-tap after '^      - uses: actions/checkout@' \
        '        with:\n          repository: LoopTier/homebrew-tap' &&
        variant_in_job tap-download-with.yml update-tap after '^          name: release-files$' \
            '          repository: LoopTier/homebrew-tap' &&
        variant_in_job tap-download-path.yml update-tap replace '^          path: release-files$' \
            '          path: packaging' ||
        return 1
    check_reader read_tap_job workflow-good.yml "$dir/tap-tree-with.yml" "$dir/tap-download-with.yml" \
        "$dir/tap-download-path.yml"
}

# A dash line with more spaces after the dash starts a step too. Its keys
# then get the rules of the step keys. In the variant, the run step has
# this form and a working-directory key. It follows a step with no with.
a_dash_line_with_wide_spaces_starts_a_step_of_the_tap_job() {
    # shellcheck disable=SC2016
    awk '
        /^  [^ ]/ { in_job = ($0 == "  update-tap:") }
        in_job && /^      - name: Write the formula into the tap$/ { skip = 1 }
        skip { next }
        { print }
        in_job && /^      - uses: actions\/checkout@/ {
            print "      -   name: Write the formula into the tap"
            print "          working-directory: release-files"
            print "          env:"
            print "            TAG: ${{ github.ref_name }}"
            print "          run: packaging/release/update-tap.sh \"$TAG\" release-files/formula/lptr.rb release-files/release/SHA256SUMS tap"
        }
    ' "$testdata/workflow-good.yml" >"$dir/tap-wide-dash.yml" || return 1
    if [ "$(grep -c -E -e '^ *run: packaging/release/update-tap[.]sh ' "$dir/tap-wide-dash.yml")" -ne 1 ]; then
        why="the variant tap-wide-dash.yml has no one run line of update-tap.sh"
        return 1
    fi
    check_reader read_tap_job workflow-good.yml "$dir/tap-wide-dash.yml"
}

# An env key at the top level of the workflow reaches the job update-tap.
the_workflow_has_no_env_key_at_the_top_level() {
    variant_replace top-env.yml '^jobs:$' 'env:\n  BASH_ENV: release-files/formula/lptr.rb\njobs:' || return 1
    check_reader read_tap_job workflow-good.yml "$dir/top-env.yml"
}

only_the_two_secret_jobs_have_the_environment_release() {
    variant_in_job env-none.yml sign-macos replace '^    environment: ' '    timeout-minutes: 60' &&
        variant_in_job env-none-tap.yml update-tap replace '^    environment: ' '    timeout-minutes: 15' &&
        variant_in_job env-other-name.yml sign-macos replace '^    environment: ' '    environment: test' &&
        variant_in_job env-object.yml update-tap replace '^    environment: ' '    environment:\n      name: release\n      deployment: false' &&
        variant_in_job env-build.yml build after '^    needs:' '    environment: release' || return 1
    check_reader read_environment workflow-good.yml "$dir/env-none.yml" "$dir/env-none-tap.yml" \
        "$dir/env-other-name.yml" "$dir/env-object.yml" "$dir/env-build.yml"
}

a_job_with_a_secret_has_no_new_key() {
    variant_in_job key-container.yml sign-macos after '^    environment: ' '    container: example.invalid/image' &&
        variant_in_job key-services.yml update-tap after '^    environment: ' '    services:\n      a:\n        image: example.invalid/image' &&
        variant_in_job key-env.yml sign-macos after '^    environment: ' '    "env":\n      BASH_ENV: signed/lptr' &&
        variant_in_job key-outputs.yml update-tap after '^    environment: ' '    outputs :\n      a: b' || return 1
    check_reader read_environment workflow-good.yml "$dir/key-container.yml" "$dir/key-services.yml" \
        "$dir/key-env.yml" "$dir/key-outputs.yml"
}

the_workflow_has_no_anchor_and_no_alias() {
    variant yaml-anchor.yml '^  check:$' '    env: &shared\n      A: b' &&
        variant yaml-alias.yml '^  build:$' '    env: *shared' &&
        variant yaml-quoted.yml '^  attest:$' '    env:\n      NOTE: "a: *x"' || return 1
    check_reader read_yaml_form workflow-good.yml "$dir/yaml-anchor.yml" "$dir/yaml-alias.yml" \
        "$dir/yaml-quoted.yml"
}

tests="
a_wrong_tag_fails
a_missing_changelog_section_fails
an_equal_tag_passes
a_pre_release_tag_of_a_release_version_fails
a_pre_release_tag_of_an_equal_version_passes
a_tag_of_another_form_fails
a_heading_with_more_text_is_not_a_section
a_path_with_a_backslash_prints_whole
an_empty_changelog_section_fails
the_section_text_prints_on_request
the_tree_version_has_a_tag_and_a_section
check_tag_usage_errors_exit_2
a_file_above_the_floor_fails
a_file_at_the_floor_passes
a_named_file_that_cannot_test_the_floor_fails
the_glibc_compare_is_numeric
a_glibc_name_without_a_number_fails
a_file_with_no_glibc_version_fails
every_file_is_checked
a_file_that_readelf_cannot_read_is_refused
glibc_floor_usage_errors_exit_2
the_release_text_of_a_version_has_its_section_and_requirements
the_release_text_of_a_pre_release_has_its_section
a_release_text_with_no_section_fails
the_release_text_takes_the_last_section_of_the_file
the_release_text_names_the_floor_of_each_linux_file
a_release_text_with_a_missing_floor_fails
release_text_usage_errors_exit_2
a_mac_file_at_the_minimum_passes
a_mac_file_with_another_minimum_fails
a_mac_file_without_a_build_version_fails
each_image_needs_one_build_version
a_build_version_with_no_minimum_fails
a_path_that_starts_with_a_dash_is_read
a_file_of_another_platform_fails
a_file_that_is_not_mach_o_is_refused
every_mac_file_is_checked
macos_floor_usage_errors_exit_2
hook_scan_prints_a_path_with_a_backslash_whole
render_writes_the_version_and_the_checksums
a_template_with_no_placeholder_fails
a_checksum_with_no_placeholder_fails
a_placeholder_with_no_value_fails
render_refuses_the_template_as_output
render_refuses_a_name_given_twice
render_refuses_an_existing_temporary_path
render_usage_errors_exit_2
the_formula_gets_the_version_and_four_checksums
the_formula_selects_the_archive_of_each_platform
the_rendered_formula_holds_no_placeholder
the_formula_has_no_service_block_and_no_step_after_the_install
the_formula_caveat_names_the_three_commands
the_formula_installs_the_files_of_the_archive
the_formula_test_runs_the_version_command
the_rendered_formula_is_ruby
only_a_tag_starts_the_workflow
each_upload_job_needs_the_check_job
no_job_runs_after_a_failed_check
each_outside_action_has_a_commit_pin
each_download_has_a_sha256_check
the_build_matrix_has_the_five_targets_and_their_runners
only_sign_macos_reads_the_signing_secrets_and_only_release_reads_the_token
only_attest_and_release_have_a_write_permission
only_the_release_job_makes_a_release
the_release_job_drafts_uploads_and_publishes_in_order
no_step_of_sign_macos_or_package_skips_a_failure
the_package_job_needs_the_signed_files
the_signing_job_runs_on_the_intel_runner
only_the_file_of_the_signing_runner_starts
no_file_of_the_build_starts_while_the_job_holds_a_credential
only_the_tap_checkout_step_reads_the_tap_key
the_tap_job_needs_the_release_and_starts_no_file_of_an_artifact
the_tap_job_has_only_the_allowed_keys
each_step_of_the_tap_job_has_only_the_with_keys_of_its_action
a_dash_line_with_wide_spaces_starts_a_step_of_the_tap_job
the_workflow_has_no_env_key_at_the_top_level
only_the_two_secret_jobs_have_the_environment_release
a_job_with_a_secret_has_no_new_key
the_workflow_has_no_anchor_and_no_alias
"

passed=0
failed=0
not_run=0
for test in $tests; do
    dir=$work/$test
    mkdir "$dir" || { printf 'test-release-checks: cannot make %s\n' "$dir" >&2; exit 2; }
    why=
    skip_reason=
    if "$test"; then
        if [ -n "$skip_reason" ]; then
            printf 'skip %s: %s\n' "$test" "$skip_reason"
            not_run=$((not_run + 1))
        else
            echo "pass $test"
            passed=$((passed + 1))
        fi
    else
        printf 'FAIL %s: %s\n' "$test" "${why:-no cause recorded}"
        failed=$((failed + 1))
    fi
done
echo "test-release-checks: $passed passed, $failed failed, $not_run not run"
if [ "$failed" -ne 0 ]; then
    exit 1
fi
