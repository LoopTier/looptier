#!/bin/sh
# Test update-tap.sh, the script of the job update-tap.
#
# Usage: test-update-tap.sh
#
# Each test prints one line: "pass <test>" or "FAIL <test>: <cause>". The
# last line gives the counts.
#
# A local bare repository is the tap. Its default branch is trunk, or
# main in one test, and it holds the tag v0.1.0. The clone of the job is a clone of depth 1, as the
# checkout of the job makes it. No test reaches a host. Each git call
# gets a HOME in the temporary folder. It reads no system configuration.
# The release files are test texts. render.sh
# writes the formula from the template of the tree.
#
# Exit codes:
#   0  no test failed
#   1  one test or more failed
#   2  a usage error, or the script cannot make its temporary folder
set -u

if [ "$#" -ne 0 ]; then
    echo "usage: test-update-tap.sh" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
script=$here/update-tap.sh
template=$here/../homebrew/lptr.rb.in
if ! work=$(mktemp -d "${TMPDIR:-/tmp}/tap-test.XXXXXX"); then
    echo "test-update-tap: cannot make a temporary folder" >&2
    exit 2
fi
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$work/home" || exit 2

targets="aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf"
formula_targets="aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu"
bot_name='github-actions[bot]'
bot_email='41898282+github-actions[bot]@users.noreply.github.com'

# git with a HOME of the test and no system configuration.
g() {
    env -i PATH="$PATH" HOME="$work/home" GIT_CONFIG_NOSYSTEM=1 LC_ALL=C git "$@"
}

# git with the identity of the person who made the tap.
seed_git() {
    env -i PATH="$PATH" HOME="$work/home" GIT_CONFIG_NOSYSTEM=1 LC_ALL=C \
        GIT_AUTHOR_NAME='Tap Owner' GIT_AUTHOR_EMAIL='owner@example.invalid' \
        GIT_COMMITTER_NAME='Tap Owner' GIT_COMMITTER_EMAIL='owner@example.invalid' git "$@"
}

# Make the tap $dir/tap.git and the clone $dir/clone of the job. The
# default branch has the name $default_branch. It holds Formula/lptr.rb
# of 0.1.0 and README.md. With the argument prerelease, the branch
# prerelease holds a formula of 0.2.0-rc.1 in a commit after it.
seed_tap() {
    seed=$dir/seed
    g init --quiet -b "$default_branch" "$seed" &&
        mkdir "$seed/Formula" &&
        printf 'class Lptr < Formula\n  version "0.1.0"\nend\n' >"$seed/Formula/lptr.rb" &&
        printf 'The tap of lptr.\n' >"$seed/README.md" &&
        g -C "$seed" add Formula/lptr.rb README.md &&
        seed_git -C "$seed" commit --quiet -m "lptr 0.1.0" &&
        g -C "$seed" tag v0.1.0 || return 1
    if [ "${1:-}" = prerelease ]; then
        g -C "$seed" switch --quiet -c prerelease &&
            printf 'class Lptr < Formula\n  version "0.2.0-rc.1"\nend\n' >"$seed/Formula/lptr.rb" &&
            g -C "$seed" add Formula/lptr.rb &&
            seed_git -C "$seed" commit --quiet -m "lptr 0.2.0-rc.1" || return 1
    fi
    g init --quiet --bare -b "$default_branch" "$dir/tap.git" &&
        g -C "$seed" push --quiet "$dir/tap.git" 'refs/heads/*:refs/heads/*' 'refs/tags/*:refs/tags/*' &&
        g clone --quiet --depth 1 "file://$dir/tap.git" "$dir/clone"
}

# Write the release files of the version $1 into $dir/files. The folder
# release/ gets test archives, install.sh, and SHA256SUMS. The file
# formula/lptr.rb gets the formula.
write_release() {
    release=$dir/files/release
    mkdir -p "$release" "$dir/files/formula" || return 1
    for target in $targets; do
        printf 'test archive of %s for %s\n' "$1" "$target" >"$release/lptr-$1-$target.tar.gz" || return 1
    done
    printf 'test install script\n' >"$release/install.sh" &&
        (cd "$release" && sha256sum -- lptr-*.tar.gz install.sh) >"$dir/files/SHA256SUMS" &&
        mv "$dir/files/SHA256SUMS" "$release/SHA256SUMS" || return 1
    set --
    for target in $formula_targets; do
        sum=$(sha256sum <"$release/lptr-$version-$target.tar.gz") || return 1
        set -- "$@" "$target=${sum%% *}"
    done
    "$here/render.sh" "$template" "$dir/files/formula/lptr.rb" "$version" "$@" >/dev/null
}

# Run update-tap.sh for the tag $1 with the PATH $update_path. Keep its
# exit status in $status, and its output in $dir/out and $dir/err.
update() {
    env -i PATH="$update_path" HOME="$work/home" GIT_CONFIG_NOSYSTEM=1 LC_ALL=C TMPDIR="$work" \
        "$script" "$1" "$dir/files/formula/lptr.rb" "$dir/files/release/SHA256SUMS" "$dir/clone" \
        >"$dir/out" 2>"$dir/err"
    status=$?
}

# Compare $status with the expected value. On a difference, keep the
# cause in $why and return 1.
want() {
    if [ "$status" -ne "$1" ]; then
        why="$2: exit $status, not $1: $(head -c 400 "$dir/err" | tr '\n' ' ')"
        return 1
    fi
}

has_err() {
    if ! grep -F -q -e "$1" "$dir/err"; then
        why="stderr has no \"$1\": $(head -c 400 "$dir/err" | tr '\n' ' ')"
        return 1
    fi
}

# Print each ref of the tap with its object.
refs() {
    g -C "$dir/tap.git" for-each-ref --format='%(refname) %(objectname)'
}

# Print the commit of the branch $1 of the tap.
tip() {
    g -C "$dir/tap.git" rev-parse --verify --quiet "refs/heads/$1^{commit}"
}

# The branch $1 of the tap holds the formula of the release files. Its
# commit has the one parent $2. README.md stays.
holds_formula() {
    if ! g -C "$dir/tap.git" show "refs/heads/$1:Formula/lptr.rb" >"$dir/tap-formula" ||
        ! cmp -s "$dir/tap-formula" "$dir/files/formula/lptr.rb"; then
        why="the branch $1 does not hold the formula of the release"
        return 1
    fi
    parents=$(g -C "$dir/tap.git" log -1 --format=%P "refs/heads/$1")
    if [ "$parents" != "$2" ]; then
        why="the commit of the branch $1 has the parents \"$parents\", not $2"
        return 1
    fi
    if [ "$(g -C "$dir/tap.git" show "refs/heads/$1:README.md")" != 'The tap of lptr.' ]; then
        why="the branch $1 lost README.md"
        return 1
    fi
    changed=$(g -C "$dir/tap.git" diff-tree -r --name-only "$2" "refs/heads/$1")
    if [ "$changed" != Formula/lptr.rb ]; then
        why="the commit of the branch $1 changes the paths \"$(printf '%s' "$changed" | tr '\n' ' ')\", not only Formula/lptr.rb"
        return 1
    fi
}

# The refs of the tap are the refs of the file $1, other than the
# branch $2.
other_refs_stay() {
    refs | grep -v -F -x -e "refs/heads/$2 $(tip "$2")" >"$dir/refs-after"
    grep -v -E "^refs/heads/$2 " "$1" >"$dir/refs-before"
    if ! cmp -s "$dir/refs-before" "$dir/refs-after"; then
        why="another ref of the tap changed: before $(tr '\n' ' ' <"$dir/refs-before"), after $(tr '\n' ' ' <"$dir/refs-after")"
        return 1
    fi
}

# Change the line $1 of the formula to the text $2. The line must exist.
edit_formula() {
    awk -v from="$1" -v to="$2" '
        $0 == from { print to; done = 1; next }
        { print }
        END { exit done ? 0 : 1 }
    ' "$dir/files/formula/lptr.rb" >"$dir/files/formula/lptr.rb.new" &&
        mv "$dir/files/formula/lptr.rb.new" "$dir/files/formula/lptr.rb"
}

# The error of a formula that differs from the render of the template.
differs="is not the template of the tree with the version 0.2.0 and the values of SHA256SUMS"

# A failed check leaves each ref of the tap as it was, and the error
# names the check.
stops_before_any_commit() {
    refs >"$dir/refs-before" || return 1
    update v0.2.0
    want 1 "the faulty formula" || return 1
    has_err "no commit was made" || return 1
    has_err "$1" || return 1
    refs >"$dir/refs-after" || return 1
    if ! cmp -s "$dir/refs-before" "$dir/refs-after"; then
        why="a ref of the tap changed after a failed check"
        return 1
    fi
}

# The default branch of this tap has the name main.
a_release_tag_writes_the_default_branch() {
    version=0.2.0
    default_branch=main
    seed_tap prerelease && write_release "$version" && refs >"$dir/refs-start" || return 1
    old=$(tip main)
    update v0.2.0
    want 0 "the release tag" || return 1
    holds_formula main "$old" && other_refs_stay "$dir/refs-start" main
}

a_pre_release_tag_writes_prerelease_and_keeps_the_default_branch() {
    version=0.2.0-rc.2
    seed_tap prerelease && write_release "$version" && refs >"$dir/refs-start" || return 1
    old=$(tip prerelease)
    update v0.2.0-rc.2
    want 0 "the pre-release tag" || return 1
    holds_formula prerelease "$old" && other_refs_stay "$dir/refs-start" prerelease
}

the_first_pre_release_run_makes_the_branch() {
    version=0.2.0-rc.1
    seed_tap && write_release "$version" && refs >"$dir/refs-start" || return 1
    if tip prerelease >/dev/null; then
        why="the tap has the branch prerelease before the run"
        return 1
    fi
    update v0.2.0-rc.1
    want 0 "the first pre-release tag" || return 1
    holds_formula prerelease "$(tip trunk)" && other_refs_stay "$dir/refs-start" prerelease
}

# The second run for one tag finds the formula on its branch. It makes
# no commit and exits 0. This holds for both kinds of tag.
a_second_run_of_one_tag_makes_no_commit() {
    seed_tap || return 1
    for tag in v0.2.0-rc.1 v0.2.0; do
        version=${tag#v}
        rm -rf "$dir/files" && write_release "$version" || return 1
        update "$tag"
        want 0 "the first run of $tag" || return 1
        refs >"$dir/refs-first" || return 1
        update "$tag"
        want 0 "the second run of $tag" || return 1
        if ! grep -F -q "no commit" "$dir/out"; then
            why="the second run of $tag does not say that it made no commit: $(tr '\n' ' ' <"$dir/out")"
            return 1
        fi
        refs >"$dir/refs-second" || return 1
        if ! cmp -s "$dir/refs-first" "$dir/refs-second"; then
            why="the second run of $tag changed a ref of the tap"
            return 1
        fi
    done
}

a_wrong_version_stops_the_script_before_any_commit() {
    version=0.2.0
    seed_tap && write_release "$version" &&
        edit_formula '  version "0.2.0"' '  version "0.2.1"' || return 1
    stops_before_any_commit "$differs"
}

a_checksum_that_sha256sums_does_not_hold_stops_the_script() {
    version=0.2.0
    seed_tap && write_release "$version" || return 1
    sum=$(grep -E -m 1 '^ +sha256 "' "$dir/files/formula/lptr.rb") || return 1
    edit_formula "$sum" '      sha256 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"' || return 1
    stops_before_any_commit "$differs"
}

# The formula swaps the values of the two Mac archives. SHA256SUMS holds
# both values.
a_swapped_value_stops_the_script() {
    version=0.2.0
    seed_tap && write_release "$version" || return 1
    first=$(grep -E -m 1 '^ +sha256 "' "$dir/files/formula/lptr.rb") &&
        second=$(grep -E '^ +sha256 "' "$dir/files/formula/lptr.rb" | sed -n 2p) &&
        [ -n "$second" ] && [ "$first" != "$second" ] || return 1
    edit_formula "$first" '      sha256 "swap"' &&
        edit_formula "$second" "$first" &&
        edit_formula '      sha256 "swap"' "$second" || return 1
    stops_before_any_commit "$differs"
}

# The Mac ARM block names install.sh on another host, with the value of
# install.sh in SHA256SUMS.
an_address_of_another_host_stops_the_script() {
    version=0.2.0
    seed_tap && write_release "$version" || return 1
    url=$(grep -F 'aarch64-apple-darwin.tar.gz"' "$dir/files/formula/lptr.rb") &&
        sum=$(awk '$2 == "install.sh" { print $1 }' "$dir/files/release/SHA256SUMS") &&
        old_sum=$(grep -E -m 1 '^ +sha256 "' "$dir/files/formula/lptr.rb") || return 1
    edit_formula "$url" '      url "https://example.invalid/x/install.sh"' &&
        edit_formula "$old_sum" "      sha256 \"$sum\"" || return 1
    stops_before_any_commit "$differs"
}

# The Mac ARM block names the archive of the 32-bit ARM Linux target, with
# its value in SHA256SUMS.
an_archive_of_another_target_in_a_block_stops_the_script() {
    version=0.2.0
    seed_tap && write_release "$version" || return 1
    name=lptr-0.2.0-armv7-unknown-linux-gnueabihf.tar.gz
    url=$(grep -F 'aarch64-apple-darwin.tar.gz"' "$dir/files/formula/lptr.rb") &&
        sum=$(awk -v name="$name" '$2 == name { print $1 }' "$dir/files/release/SHA256SUMS") &&
        old_sum=$(grep -E -m 1 '^ +sha256 "' "$dir/files/formula/lptr.rb") || return 1
    edit_formula "$url" "      url \"https://github.com/LoopTier/looptier/releases/download/v0.2.0/$name\"" &&
        edit_formula "$old_sum" "      sha256 \"$sum\"" || return 1
    stops_before_any_commit "$differs"
}

# SHA256SUMS holds no line for the archive of one target of the formula.
a_sha256sums_without_an_archive_of_the_formula_stops_the_script() {
    version=0.2.0
    seed_tap && write_release "$version" || return 1
    grep -v -F 'lptr-0.2.0-x86_64-unknown-linux-gnu.tar.gz' "$dir/files/release/SHA256SUMS" >"$dir/sums" &&
        mv "$dir/sums" "$dir/files/release/SHA256SUMS" || return 1
    stops_before_any_commit "SHA256SUMS holds no single line for lptr-0.2.0-x86_64-unknown-linux-gnu.tar.gz"
}

# The test block of the formula keeps its template mark. The version
# line and each checksum are right.
a_template_mark_stops_the_script() {
    version=0.2.0
    seed_tap && write_release "$version" || return 1
    line=$(grep -F 'assert_match "lptr 0.2.0+"' "$dir/files/formula/lptr.rb") || return 1
    edit_formula "$line" '    assert_match "lptr @VERSION@+", shell_output("#{bin}/lptr --version")' || return 1
    stops_before_any_commit "$differs"
}

# The tap refuses each push with a hook of the bare repository.
a_push_that_the_tap_refuses_fails_the_script() {
    version=0.2.0
    seed_tap && write_release "$version" || return 1
    printf '#!/bin/sh\necho "the test tap refuses each push" >&2\nexit 1\n' >"$dir/tap.git/hooks/pre-receive" &&
        chmod 755 "$dir/tap.git/hooks/pre-receive" && refs >"$dir/refs-before" || return 1
    update v0.2.0
    want 1 "the refused push" || return 1
    has_err "the tap refused the push of lptr 0.2.0 to the branch trunk" || return 1
    refs >"$dir/refs-after" || return 1
    if ! cmp -s "$dir/refs-before" "$dir/refs-after"; then
        why="a ref of the tap changed after a refused push"
        return 1
    fi
}

# A git of the test runs the real git. After the first fetch, it adds a
# commit of another writer to the branch trunk of the tap. The push of
# the script then is no fast-forward. The tap must refuse it.
a_branch_that_moves_after_the_fetch_keeps_its_new_tip() {
    version=0.2.0
    seed_tap && write_release "$version" || return 1
    real=$(command -v git) || return 1
    mkdir "$dir/bin" && cat >"$dir/bin/git" <<EOF && chmod 755 "$dir/bin/git" || return 1
#!/bin/sh
"$real" "\$@" || exit
[ "\$3" = fetch ] && [ ! -e "$dir/moved" ] || exit 0
GIT_AUTHOR_NAME='Other Writer' GIT_AUTHOR_EMAIL='other@example.invalid' \\
    GIT_COMMITTER_NAME='Other Writer' GIT_COMMITTER_EMAIL='other@example.invalid' \\
    "$real" -C "$dir/seed" commit --quiet --allow-empty -m 'a commit of another writer' &&
    "$real" -C "$dir/seed" push --quiet "$dir/tap.git" HEAD:refs/heads/trunk &&
    "$real" -C "$dir/seed" rev-parse HEAD >"$dir/moved"
EOF
    update_path=$dir/bin:$PATH
    update v0.2.0
    want 1 "the push after a move of the branch" || return 1
    has_err "the tap refused the push of lptr 0.2.0 to the branch trunk" || return 1
    if ! moved=$(cat "$dir/moved" 2>/dev/null) || [ -z "$moved" ]; then
        why="the git of the test did not move the branch trunk"
        return 1
    fi
    if [ "$(tip trunk)" != "$moved" ]; then
        why="the branch trunk is at $(tip trunk), not at the moved tip $moved"
        return 1
    fi
}

# A git of the test runs the real git. After the first fetch, it adds a
# line to the formula of the release files. The compare is then done, so
# the commit must hold the render of the script, not the changed file.
the_commit_holds_the_render_of_the_script() {
    version=0.2.0
    seed_tap && write_release "$version" && cp "$dir/files/formula/lptr.rb" "$dir/render.rb" || return 1
    real=$(command -v git) || return 1
    mkdir "$dir/bin" && cat >"$dir/bin/git" <<EOF && chmod 755 "$dir/bin/git" || return 1
#!/bin/sh
"$real" "\$@" || exit
[ "\$3" = fetch ] && [ ! -e "$dir/changed" ] || exit 0
echo '# a line after the compare' >>"$dir/files/formula/lptr.rb" && : >"$dir/changed"
EOF
    update_path=$dir/bin:$PATH
    update v0.2.0
    want 0 "the release tag" || return 1
    if [ ! -e "$dir/changed" ] || cmp -s "$dir/render.rb" "$dir/files/formula/lptr.rb"; then
        why="the git of the test did not change the formula of the release files"
        return 1
    fi
    if ! g -C "$dir/tap.git" show "refs/heads/trunk:Formula/lptr.rb" >"$dir/tap-formula" ||
        ! cmp -s "$dir/tap-formula" "$dir/render.rb"; then
        why="the branch trunk does not hold the render of the script: $(tail -n 1 "$dir/tap-formula" 2>/dev/null)"
        return 1
    fi
}

the_commit_has_the_subject_and_the_bot_author() {
    version=0.2.0-rc.1
    seed_tap && write_release "$version" || return 1
    update v0.2.0-rc.1
    want 0 "the pre-release tag" || return 1
    got=$(g -C "$dir/tap.git" log -1 --format='%s|%b|%an|%ae|%cn|%ce' refs/heads/prerelease)
    expected="lptr 0.2.0-rc.1||$bot_name|$bot_email|$bot_name|$bot_email"
    if [ "$got" != "$expected" ]; then
        why="the commit is \"$got\", not \"$expected\""
        return 1
    fi
}

# A pre-release tag must not write the default branch of the tap.
a_tap_with_the_default_branch_prerelease_is_refused() {
    version=0.2.0-rc.1
    default_branch=prerelease
    seed_tap && write_release "$version" && refs >"$dir/refs-before" || return 1
    update v0.2.0-rc.1
    want 2 "the default branch prerelease" || return 1
    has_err "the default branch of the tap has the name prerelease" || return 1
    refs >"$dir/refs-after" || return 1
    if ! cmp -s "$dir/refs-before" "$dir/refs-after"; then
        why="a ref of the tap changed after the refusal"
        return 1
    fi
}

a_tag_of_another_form_is_refused() {
    version=0.2.0
    seed_tap && write_release "$version" && refs >"$dir/refs-before" || return 1
    for tag in 0.2.0 v0.2 v0.2.0-beta.1 "v0.2.0
v0.2.0"; do
        update "$tag"
        want 2 "the tag $tag" || return 1
        has_err "does not have the form" || return 1
    done
    refs >"$dir/refs-after" || return 1
    if ! cmp -s "$dir/refs-before" "$dir/refs-after"; then
        why="a ref of the tap changed after a refused tag"
        return 1
    fi
}

tests="
a_release_tag_writes_the_default_branch
a_pre_release_tag_writes_prerelease_and_keeps_the_default_branch
the_first_pre_release_run_makes_the_branch
a_second_run_of_one_tag_makes_no_commit
a_wrong_version_stops_the_script_before_any_commit
a_checksum_that_sha256sums_does_not_hold_stops_the_script
a_swapped_value_stops_the_script
an_address_of_another_host_stops_the_script
an_archive_of_another_target_in_a_block_stops_the_script
a_sha256sums_without_an_archive_of_the_formula_stops_the_script
a_template_mark_stops_the_script
a_push_that_the_tap_refuses_fails_the_script
a_branch_that_moves_after_the_fetch_keeps_its_new_tip
the_commit_holds_the_render_of_the_script
the_commit_has_the_subject_and_the_bot_author
a_tap_with_the_default_branch_prerelease_is_refused
a_tag_of_another_form_is_refused
"

passed=0
failed=0
for test in $tests; do
    dir=$work/$test
    mkdir "$dir" || { printf 'test-update-tap: cannot make %s\n' "$dir" >&2; exit 2; }
    why=
    default_branch=trunk
    update_path=$PATH
    if "$test"; then
        echo "pass $test"
        passed=$((passed + 1))
    else
        printf 'FAIL %s: %s\n' "$test" "${why:-no cause recorded}"
        failed=$((failed + 1))
    fi
done
echo "test-update-tap: $passed passed, $failed failed"
if [ "$failed" -ne 0 ]; then
    exit 1
fi
