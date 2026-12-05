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
# not change.
#
# Before any commit, the script checks the formula. Its one version line
# must hold the version of the tag. Each archive address must have its
# sha256 line on the next line. The value must be the value of
# SHA256SUMS for the file name at the end of the address. No template
# mark of render.sh may stay in the formula.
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
#   2  a usage error, a tag of another form, or a git command other than
#      the push failed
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

# The checks of the formula. awk reads SHA256SUMS first and keeps each
# line of the form "<64 hex digits>  <name>". It then prints one line for
# each fault of the formula.
faults=$(LC_ALL=C awk -v version="$version" '
    FILENAME == ARGV[1] {
        if ($0 ~ /^[0-9a-f]+  [^ ]+$/ && length($1) == 64) known[$0] = 1
        next
    }
    /@VERSION@|@SHA256_[A-Za-z0-9_-]+@/ { print FNR ": a template mark stays: " $0 }
    /^[ ]*version[ ]+"/ {
        versions++
        value = $0
        sub(/^[ ]*version[ ]+"/, "", value)
        if (value != (version "\"")) print FNR ": the version line does not hold " version ": " $0
    }
    /^[ ]*sha256[ ]+"/ {
        if (address != FNR - 1) print FNR ": the sha256 line has no address line before it"
        else {
            sum = $0
            sub(/^[ ]*sha256[ ]+"/, "", sum)
            sub(/"[ ]*$/, "", sum)
            if (!((sum "  " name) in known)) print FNR ": SHA256SUMS holds no line " sum "  " name
        }
    }
    address == FNR - 1 && address > 0 && $0 !~ /^[ ]*sha256[ ]+"/ {
        print address ": the address line has no sha256 line after it"
    }
    /^[ ]*url[ ]+"/ {
        addresses++
        address = FNR
        name = $0
        sub(/"[ ]*$/, "", name)
        sub(/^.*\//, "", name)
    }
    END {
        if (address == FNR && address > 0) print address ": the address line has no sha256 line after it"
        if (versions != 1) print "the formula has " versions + 0 " version lines, not 1"
        if (addresses == 0) print "the formula has no archive address"
    }
' "$sums" "$formula") || {
    echo "update-tap: awk cannot read the formula or SHA256SUMS" >&2
    exit 2
}
if [ -n "$faults" ]; then
    printf 'update-tap: the formula %s fails its checks; no commit was made:\n%s\n' "$formula" "$faults" >&2
    exit 1
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/update-tap.XXXXXX") || {
    echo "update-tap: cannot make a temporary folder" >&2
    exit 2
}
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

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

blob=$(git -C "$clone" hash-object -w --stdin <"$formula") ||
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
