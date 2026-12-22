#!/bin/sh
# Make the release files from one lptr file for each target.
#
# Usage: package.sh <version> <time> <build folder> <tree> <output folder> <native lptr>
#
# <version>        the release version, for example 0.1.0 or 0.1.0-rc.1
# <time>           the time of each archive member, in seconds since
#                  1970-01-01 UTC, for example the commit time of the tag
# <build folder>   holds <build folder>/lptr-<target>/lptr for each target
# <tree>           the source tree: the license files, install.sh, and
#                  packaging/homebrew/lptr.rb.in
# <output folder>  a folder that does not exist yet
# <native lptr>    the lptr file that this runner can start; it writes the
#                  completion scripts and the manual page
#
# The script runs on a Linux runner only. It needs GNU tar, "gzip -n",
# sha256sum, and the files render.sh and platforms.sh beside it.
#
# The output folder gets two folders:
#   release/  the archive lptr-<version>-<platform>.tar.gz of each target,
#             install.sh with the version, and SHA256SUMS. SHA256SUMS has
#             one sha256sum line for each archive and for install.sh.
#   formula/  lptr.rb, the Homebrew formula with the version and the
#             SHA-256 of the four archives that it names
#
# platforms.sh gives the platform name of each target.
#
# Each archive holds one folder lptr-<version>-<platform>. It holds lptr,
# lptr.1, LICENSE-APACHE, NOTICE, THIRD-PARTY.md, and the
# folder completions. That folder holds lptr.bash, lptr.fish, and _lptr. The members
# are in byte order of their names, with no "./" prefix. lptr and each
# folder have the mode 755, and each other file has 644. The owner and
# the group are the numbers 0 with no names, and each member has the
# time <time>. So two runs with the same inputs give the same archives.
#
# The script starts the native lptr with LC_ALL=C, so the texts are in
# English. A zipped artifact keeps no file mode. So the script starts a
# copy of the native lptr with the mode 755.
#
# The script writes into a temporary folder beside the output folder.
# It renames that folder to the output folder at the end. On a failure,
# no output folder and no temporary folder stay.
#
# Exit codes:
#   0  the script wrote the output folder
#   1  an input is missing or empty, or the native lptr failed or wrote
#      an empty text. stderr names the cause.
#   2  a usage error, the output folder exists, or a tool is missing or
#      is not GNU tar. Or tar, gzip, sha256sum, or the render script
#      failed.
# Another failed command, such as cp, stops the script with its own exit
# code. In each case of failure, no output folder exists.
set -eu

usage() {
    echo "usage: package.sh <version> <time> <build folder> <tree> <output folder> <native lptr>" >&2
    exit 2
}

if [ "$#" -ne 6 ]; then
    usage
fi
version=$1
time=$2
build=$3
tree=$4
output=$5
native=$6
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=platforms.sh
. "$here/platforms.sh"

# The five targets of the release, and the four of the formula.
targets="aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf"
formula_targets="aarch64-apple-darwin x86_64-apple-darwin x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu"
# The text files of the tree in each archive.
licenses="LICENSE-APACHE NOTICE THIRD-PARTY.md"

stop() {
    printf 'package: %s\n' "$1" >&2
    exit 1
}

# grep -x reads each line alone, so a value with a newline fails first.
nl='
'
matches() {
    case $1 in
        *"$nl"*) return 1 ;;
    esac
    printf '%s\n' "$1" | grep -E -x -q "$2"
}

if ! matches "$version" '[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?'; then
    printf 'package: the version %s does not have the form <x>.<y>.<z> or <x>.<y>.<z>-rc.<n>\n' "$version" >&2
    exit 2
fi
if ! matches "$time" '[0-9]+'; then
    printf 'package: the time %s is not a number of seconds\n' "$time" >&2
    exit 2
fi
if [ -e "$output" ] || [ -L "$output" ]; then
    printf 'package: the output folder %s exists\n' "$output" >&2
    exit 2
fi
for tool in tar gzip sha256sum; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'package: the tool %s is missing\n' "$tool" >&2
        exit 2
    fi
done
case $(tar --version 2>/dev/null | head -n 1) in
    *"GNU tar"*) ;;
    *)
        echo "package: tar is not GNU tar" >&2
        exit 2
        ;;
esac
if [ ! -f "$here/render.sh" ]; then
    printf 'package: the render script %s is missing\n' "$here/render.sh" >&2
    exit 2
fi

# The inputs. Each one must be a file that is not empty.
for target in $targets; do
    if [ ! -f "$build/lptr-$target/lptr" ] || [ ! -s "$build/lptr-$target/lptr" ]; then
        stop "the lptr file of $target is missing or empty: $build/lptr-$target/lptr"
    fi
done
for name in $licenses install.sh packaging/homebrew/lptr.rb.in; do
    if [ ! -f "$tree/$name" ] || [ ! -s "$tree/$name" ]; then
        stop "the file $name of the tree is missing or empty: $tree/$name"
    fi
done
if [ ! -f "$native" ] || [ ! -s "$native" ]; then
    stop "the native lptr file is missing or empty: $native"
fi

parent=$(dirname "$output")
if ! work=$(mktemp -d "$parent/.package.XXXXXX"); then
    printf 'package: cannot make a temporary folder in %s\n' "$parent" >&2
    exit 2
fi
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# Run the native lptr copy with the arguments. Keep its stdout in the file
# $1. A failed start, an exit above 0, or an empty text stops the script.
# The run gets its own home folder and an empty environment.
mkdir "$work/home" "$work/text"
cp "$native" "$work/native-lptr"
chmod 755 "$work/native-lptr"
write_text() {
    file=$1
    shift
    set +e
    env -i HOME="$work/home" PATH=/usr/bin:/bin LC_ALL=C "$work/native-lptr" "$@" >"$file"
    status=$?
    set -e
    if [ "$status" -ne 0 ]; then
        stop "the native lptr exited $status for: lptr $*"
    fi
    if [ ! -s "$file" ]; then
        stop "the native lptr wrote no text for: lptr $*"
    fi
}
write_text "$work/text/lptr.bash" completions bash
write_text "$work/text/lptr.fish" completions fish
write_text "$work/text/_lptr" completions zsh
write_text "$work/text/lptr.1" man

result=$work/result
mkdir "$result" "$result/release" "$result/formula"
# One archive for each target. The members go to tar in byte order, and
# tar does not descend into a folder.
for target in $targets; do
    folder=lptr-$version-$(platform_of "$target")
    stage=$work/stage-$target
    mkdir "$stage" "$stage/$folder" "$stage/$folder/completions"
    cp "$build/lptr-$target/lptr" "$stage/$folder/lptr"
    for name in $licenses; do
        cp "$tree/$name" "$stage/$folder/$name"
    done
    cp "$work/text/lptr.1" "$stage/$folder/lptr.1"
    for name in lptr.bash lptr.fish _lptr; do
        cp "$work/text/$name" "$stage/$folder/completions/$name"
    done
    chmod 755 "$stage/$folder" "$stage/$folder/completions" "$stage/$folder/lptr"
    chmod 644 "$stage/$folder/lptr.1" "$stage/$folder/completions/"*
    for name in $licenses; do
        chmod 644 "$stage/$folder/$name"
    done
    members=$(printf '%s\n' "$folder/" "$folder/completions/" "$folder/lptr" "$folder/lptr.1" \
        "$folder/LICENSE-APACHE" "$folder/NOTICE" "$folder/THIRD-PARTY.md" \
        "$folder/completions/lptr.bash" "$folder/completions/lptr.fish" "$folder/completions/_lptr" |
        LC_ALL=C sort | sed -e 's|/$||')
    # A member name holds no space, so the split of the list is safe.
    # shellcheck disable=SC2086
    if ! tar --create --format=ustar --no-recursion --owner=0 --group=0 --numeric-owner \
        --mtime="@$time" --file="$work/$folder.tar" -C "$stage" $members; then
        printf 'package: tar cannot write %s.tar\n' "$folder" >&2
        exit 2
    fi
    if ! gzip -n -9 -c "$work/$folder.tar" >"$result/release/$folder.tar.gz"; then
        printf 'package: gzip cannot write %s.tar.gz\n' "$folder" >&2
        exit 2
    fi
done

# The install script and the formula. The formula names four archives.
if ! "$here/render.sh" "$tree/install.sh" "$result/release/install.sh" "$version"; then
    echo "package: the render of install.sh failed" >&2
    exit 2
fi
chmod 644 "$result/release/install.sh"
set --
for target in $formula_targets; do
    platform=$(platform_of "$target")
    sum=$(sha256sum <"$result/release/lptr-$version-$platform.tar.gz")
    set -- "$@" "$platform=${sum%% *}"
done
if ! "$here/render.sh" "$tree/packaging/homebrew/lptr.rb.in" "$result/formula/lptr.rb" "$version" "$@"; then
    echo "package: the render of lptr.rb failed" >&2
    exit 2
fi
chmod 644 "$result/formula/lptr.rb"

# SHA256SUMS: one line for each archive and for install.sh, in byte
# order of the names.
names=$(for target in $targets; do printf 'lptr-%s-%s.tar.gz\n' "$version" "$(platform_of "$target")"; done |
    { cat; echo install.sh; } | LC_ALL=C sort)
# shellcheck disable=SC2086
if ! (cd "$result/release" && sha256sum -- $names) >"$work/SHA256SUMS"; then
    echo "package: sha256sum failed" >&2
    exit 2
fi
mv "$work/SHA256SUMS" "$result/release/SHA256SUMS"
chmod 644 "$result/release/SHA256SUMS"

if ! mv -T "$result" "$output"; then
    printf 'package: cannot rename the result to %s\n' "$output" >&2
    exit 2
fi
printf 'package: wrote %s\n' "$output"
