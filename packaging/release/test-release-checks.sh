#!/bin/sh
# Test the check scripts of the release workflow.
#
# Usage: test-release-checks.sh
#
# Each test prints one line: "pass <test>", "FAIL <test>: <cause>", or
# "skip <test>: <reason>". A skipped test did not run, and it is not a
# pass. The last line gives the three counts.
#
# Exit codes:
#   0  no test failed
#   1  one test or more failed
#   2  a usage error, or the script cannot make its temporary folder
set -u

if [ "$#" -ne 0 ]; then
    echo "usage: test-release-checks.sh" >&2
    exit 2
fi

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
    want 0 "tag v1.2.3-rc.1 on version 1.2.3-rc.1"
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
    want 0 "tag v$version on the tree" || return 1
    run "$here/check-tag.sh" "v$version-rc.1" "$dir/Cargo.toml" "$dir/CHANGELOG.md"
    want 1 "tag v$version-rc.1 on the tree"
}

check_tag_usage_errors_exit_2() {
    write_manifest 1.2.3
    write_changelog
    run "$here/check-tag.sh"
    want 2 "no argument" || return 1
    run "$here/check-tag.sh" v1.2.3 "$dir/Cargo.toml"
    want 2 "two arguments" || return 1
    run "$here/check-tag.sh" --print-section v1.2.3 "$dir/Cargo.toml"
    want 2 "--print-section and two arguments" || return 1
    run "$here/check-tag.sh" --notes v1.2.3 "$dir/Cargo.toml"
    want 2 "an unknown option" || return 1
    run "$here/check-tag.sh" v1.2.3 "$dir/absent.toml" "$dir/CHANGELOG.md"
    want 2 "a missing Cargo.toml" || return 1
    run "$here/check-tag.sh" v1.2.3 "$dir/Cargo.toml" "$dir/absent.md"
    want 2 "a missing CHANGELOG.md" || return 1
    printf '[package]\nversion = "1.2.3"\n' >"$dir/package-only.toml"
    run "$here/check-tag.sh" v1.2.3 "$dir/package-only.toml" "$dir/CHANGELOG.md"
    want 2 "no [workspace.package] version" &&
        has_err "[workspace.package]" "no [workspace.package] version"
}

# The workflow must start on a tag push only. The test reads the top-level
# "on:" block in its block form: one key "push" with one key "tags", and
# only the tag pattern v*.
only_a_tag_starts_the_workflow() {
    workflow=$root/.github/workflows/release.yml
    if [ ! -f "$workflow" ]; then
        skip_because "the workflow file .github/workflows/release.yml is absent"
        return 0
    fi
    keys=$(awk '
        /^on:[[:space:]]*$/ { in_on = 1; next }
        in_on && /^[^[:space:]#]/ { exit }
        in_on && /^[[:space:]]+[A-Za-z_-]+:/ { key = $1; sub(/:.*$/, "", key); print key }
    ' "$workflow")
    patterns=$(awk '
        /^on:[[:space:]]*$/ { in_on = 1; next }
        in_on && /^[^[:space:]#]/ { exit }
        in_on && /^[[:space:]]+-[[:space:]]/ { item = $2; gsub(/["'\'']/, "", item); print item }
    ' "$workflow")
    if [ "$keys" != "push
tags" ]; then
        why="the keys of the on: block are not push and tags only: $(printf '%s' "$keys" | tr '\n' ' ')"
        return 1
    fi
    if [ "$patterns" != "v*" ]; then
        why="the tag patterns are not v* only: $(printf '%s' "$patterns" | tr '\n' ' ')"
        return 1
    fi
}

tests="
a_wrong_tag_fails
a_missing_changelog_section_fails
an_equal_tag_passes
a_pre_release_tag_of_a_release_version_fails
a_pre_release_tag_of_an_equal_version_passes
a_tag_of_another_form_fails
an_empty_changelog_section_fails
the_section_text_prints_on_request
the_tree_version_has_a_tag_and_a_section
check_tag_usage_errors_exit_2
only_a_tag_starts_the_workflow
"

passed=0
failed=0
not_run=0
for test in $tests; do
    dir=$work/$test
    mkdir "$dir" || { echo "test-release-checks: cannot make $dir" >&2; exit 2; }
    why=
    skip_reason=
    if "$test"; then
        if [ -n "$skip_reason" ]; then
            echo "skip $test: $skip_reason"
            not_run=$((not_run + 1))
        else
            echo "pass $test"
            passed=$((passed + 1))
        fi
    else
        echo "FAIL $test: ${why:-no cause recorded}"
        failed=$((failed + 1))
    fi
done
echo "test-release-checks: $passed passed, $failed failed, $not_run not run"
if [ "$failed" -ne 0 ]; then
    exit 1
fi
