#!/bin/sh
# Write the Homebrew formula of a release into a clone of the tap, and
# push it.
#
# Usage: update-tap.sh <tag> <formula> <SHA256SUMS> <tap clone>
#
# <tag>         the release tag, v<version> or v<version>-rc.<n>, as for
#               check-tag.sh
# <formula>     lptr.rb, the rendered formula of the release
# <SHA256SUMS>  the checksum file of the release
# <tap clone>   a clone of the tap with exactly one remote. The push goes
#               to that remote.
#
# A release tag writes the default branch of the tap. A pre-release tag
# writes the branch "prerelease". When that branch does not exist, the
# script makes it from the default branch. The default branch then does
# not change. The script refuses a tap whose default branch has the name
# prerelease.
#
# Before any commit, the script renders the template of the tree with
# render.sh. The render takes the version of the tag and the values of
# SHA256SUMS. The formula must equal the result, byte for byte. The commit
# takes the render, so a later change of <formula> does not reach the tap.
#
# The script makes the commit with the git plumbing commands, in a
# temporary index file. So the work tree of the clone does not change.
# The commit has the subject "lptr <version>", and its author is
# github-actions[bot]. When Formula/lptr.rb already holds the same bytes,
# the script makes no commit. So a second run for one tag changes
# nothing. The push names the branch, and it never forces. The script
# never deletes a branch or a tag.
#
# Exit codes:
#   0  the script pushed the commit, or the branch already holds the
#      formula
#   1  a check of the formula failed, or the tap refused the push. stderr
#      names the cause. No commit reached the tap.
#   2  a usage error or a tag of another form. Or the render, cmp, or a
#      git command other than the push failed. Or the default branch of
#      the tap has the name prerelease.
set -eu

usage() {
    echo "usage: update-tap.sh <tag> <formula> <SHA256SUMS> <tap clone>" >&2
    exit 2
}

if [ "$#" -ne 4 ]; then
    usage
fi
tag=$1
formula=$2
sums=$3
clone=$4

# The tag form of check-tag.sh. grep -x reads each line alone, so a tag
# with a newline fails first.
nl='
'
case $tag in
    *"$nl"*) form=bad ;;
    *)
        if printf '%s\n' "$tag" |
            grep -E -x -q 'v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?'; then
            form=good
        else
            form=bad
        fi
        ;;
esac
if [ "$form" != good ]; then
    printf 'update-tap: the tag %s does not have the form v<version> or v<version>-rc.<n>\n' "$tag" >&2
    exit 2
fi
version=${tag#v}

for file in "$formula" "$sums"; do
    if [ ! -f "$file" ] || [ ! -r "$file" ]; then
        printf 'update-tap: cannot read %s\n' "$file" >&2
        exit 2
    fi
done
if [ ! -d "$clone" ]; then
    printf 'update-tap: the tap clone %s is no folder\n' "$clone" >&2
    exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=platforms.sh
. "$here/platforms.sh"
template=$here/../homebrew/lptr.rb.in
# The four targets of the formula, as in package.sh.
formula_targets="aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu"

work=$(mktemp -d "${TMPDIR:-/tmp}/update-tap.XXXXXX") || {
    echo "update-tap: cannot make a temporary folder" >&2
    exit 2
}
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# The check of the formula. SHA256SUMS must hold exactly one line
# "<64 hex digits>  <name>" for the archive of each target. The render
# takes these values in the form of package.sh.
set --
for target in $formula_targets; do
    platform=$(platform_of "$target")
    sum=$(LC_ALL=C awk -v name="lptr-$version-$platform.tar.gz" '
        $0 ~ /^[0-9a-f]+  [^ ]+$/ && length($1) == 64 && $2 == name { print $1; lines++ }
        END { exit lines != 1 }
    ' "$sums") || {
        printf 'update-tap: SHA256SUMS holds no single line for lptr-%s-%s.tar.gz; no commit was made\n' "$version" "$platform" >&2
        exit 1
    }
    set -- "$@" "$platform=$sum"
done
if ! "$here/render.sh" "$template" "$work/lptr.rb" "$version" "$@" >/dev/null; then
    printf 'update-tap: the render of the template %s failed\n' "$template" >&2
    exit 2
fi
set +e
cmp -- "$work/lptr.rb" "$formula" >&2
status=$?
set -e
case $status in
    0) ;;
    1)
        printf 'update-tap: the formula %s is not the template of the tree with the version %s and the values of SHA256SUMS; no commit was made\n' "$formula" "$version" >&2
        exit 1
        ;;
    *)
        printf 'update-tap: cmp cannot compare the formula %s\n' "$formula" >&2
        exit 2
        ;;
esac

git_fail() {
    printf 'update-tap: %s\n' "$1" >&2
    exit 2
}

remotes=$(git -C "$clone" remote) || git_fail "git cannot read the remotes of $clone"
case $remotes in
    "" | *"$nl"*) git_fail "the tap clone $clone has no remote or more than one remote" ;;
esac
remote=$remotes

case $tag in
    *-rc.*) branch=prerelease ;;
    *) branch= ;;
esac

# One read of the tap. A line "ref: refs/heads/<name> TAB HEAD" names the
# default branch. A line "<commit> TAB refs/heads/prerelease" tells that
# the branch prerelease exists.
git -C "$clone" ls-remote --symref "$remote" HEAD refs/heads/prerelease >"$work/refs" ||
    git_fail "git ls-remote cannot read the tap"
default=$(LC_ALL=C awk -F '\t' '$1 ~ /^ref: refs\/heads\// && $2 == "HEAD" { sub(/^ref: refs\/heads\//, "", $1); print $1; exit }' "$work/refs")
[ -n "$default" ] || git_fail "the tap names no default branch"
[ "$default" != prerelease ] || git_fail "the default branch of the tap has the name prerelease"
base_branch=$default
if [ -z "$branch" ]; then
    branch=$default
elif LC_ALL=C awk -F '\t' '$2 == "refs/heads/prerelease" { found = 1 } END { exit !found }' "$work/refs"; then
    base_branch=prerelease
fi

git -C "$clone" fetch --quiet --no-tags "$remote" "refs/heads/$base_branch" ||
    git_fail "git cannot fetch the branch $base_branch of the tap"
base=$(git -C "$clone" rev-parse --verify --quiet 'FETCH_HEAD^{commit}') ||
    git_fail "the fetch of $base_branch gave no commit"

blob=$(git -C "$clone" hash-object -w --stdin <"$work/lptr.rb") ||
    git_fail "git cannot store the formula"
old=$(git -C "$clone" rev-parse --verify --quiet "$base:Formula/lptr.rb") || old=
if [ "$blob" = "$old" ]; then
    if [ "$base_branch" = "$branch" ]; then
        printf 'update-tap: the branch %s already holds the formula of lptr %s; no commit\n' "$branch" "$version"
        exit 0
    fi
    commit=$base
else
    index=$work/index
    GIT_INDEX_FILE=$index git -C "$clone" read-tree "$base" ||
        git_fail "git cannot read the tree of $base_branch"
    GIT_INDEX_FILE=$index git -C "$clone" update-index --add --cacheinfo "100644,$blob,Formula/lptr.rb" ||
        git_fail "git cannot put the formula into the index"
    tree=$(GIT_INDEX_FILE=$index git -C "$clone" write-tree) ||
        git_fail "git cannot write the tree"
    # The address of the bot is the one of the usage text of
    # actions/checkout v7.0.1.
    commit=$(GIT_AUTHOR_NAME='github-actions[bot]' \
        GIT_AUTHOR_EMAIL='41898282+github-actions[bot]@users.noreply.github.com' \
        GIT_COMMITTER_NAME='github-actions[bot]' \
        GIT_COMMITTER_EMAIL='41898282+github-actions[bot]@users.noreply.github.com' \
        git -C "$clone" commit-tree "$tree" -p "$base" -m "lptr $version") ||
        git_fail "git cannot make the commit"
fi

if ! git -C "$clone" push "$remote" "$commit:refs/heads/$branch"; then
    printf 'update-tap: the tap refused the push of lptr %s to the branch %s\n' "$version" "$branch" >&2
    exit 1
fi
printf 'update-tap: pushed lptr %s to the branch %s of the tap\n' "$version" "$branch"
