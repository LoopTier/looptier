#!/bin/sh
# Write the text of the release of a version tag.
#
# Usage: release-text.sh <tag> <Cargo.toml> <CHANGELOG.md> <floor> <build folder>
#
# <tag>           the release tag, for example v0.1.0 or v0.1.0-rc.1
# <Cargo.toml>    the manifest with the workspace version
# <CHANGELOG.md>  the change log with a section for the version
# <floor>         the highest glibc version that a Linux file can need
# <build folder>  holds <build folder>/lptr-<target>/lptr for each target
#
# The text has four parts, in this order:
#   1. the section of the version in CHANGELOG.md, as check-tag.sh
#      prints it;
#   2. the glibc version that each of the three Linux files needs;
#   3. the line "macOS 13 or later";
#   4. two sentences about the first start of the macOS file.
# The text names each Linux file by the platform name of platforms.sh.
# glibc-floor.sh measures the glibc version of each Linux file. These are
# the files of the archives. The variable READELF names another readelf
# program for that script. The script prints the text on stdout only
# after each part is complete.
#
# Exit codes:
#   0  the script printed the text
#   1  check-tag.sh found a wrong tag or no section. Or a Linux file is
#      missing or empty, or glibc-floor.sh found no version or a version
#      above the floor. stderr names the cause.
#   2  a usage error, or a script cannot read a file
set -eu

usage() {
    echo "usage: release-text.sh <tag> <Cargo.toml> <CHANGELOG.md> <floor> <build folder>" >&2
    exit 2
}

if [ "$#" -ne 5 ]; then
    usage
fi
tag=$1
manifest=$2
changelog=$3
floor=$4
build=$5
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source-path=SCRIPTDIR source=platforms.sh
. "$here/platforms.sh"

# The three Linux targets, in the order of the text.
linux_targets="x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf"

stop() {
    printf 'release-text: %s\n' "$2" >&2
    exit "$1"
}

# check-tag.sh exits 1 for a wrong tag or a missing section. It exits 2
# for a usage error or a file that it cannot read. This script keeps
# that code.
set +e
section=$("$here/check-tag.sh" --print-section "$tag" "$manifest" "$changelog")
status=$?
set -e
if [ "$status" -ne 0 ]; then
    stop "$status" "check-tag.sh exited $status; the text has no section"
fi

# One line for each Linux file. glibc-floor.sh prints the line
# "glibc-floor: <file> needs glibc <version>" on stdout.
floors=
for target in $linux_targets; do
    file=$build/lptr-$target/lptr
    if [ ! -f "$file" ] || [ ! -s "$file" ]; then
        stop 1 "the lptr file of $target is missing or empty: $file"
    fi
    set +e
    line=$("$here/glibc-floor.sh" "$floor" "$file")
    status=$?
    set -e
    if [ "$status" -ne 0 ]; then
        stop "$status" "glibc-floor.sh exited $status for $target; the text has no floor"
    fi
    # On exit 0, the version has the form <number>.<number>...; the tests
    # compare the whole text, so they see another form.
    version=${line##* needs glibc }
    floors="$floors- $(platform_of "$target"): glibc $version or later
"
done

printf '%s\n\n### Requirements\n\n%s- macOS 13 or later\n\n%s\n%s\n' "$section" "$floors" \
    "A bare program takes no stapled ticket, so macOS gets the ticket online at the first start." \
    "So the first start of the macOS file needs a network path to Apple."
