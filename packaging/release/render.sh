#!/bin/sh
# Write the release version and the checksums into a copy of a template.
#
# Usage: render.sh <template> <output> <version> [<name>=<sha256>]...
#
# The template holds placeholders of two kinds:
#   @VERSION@        the release version, for example 0.1.0 or 0.1.0-rc.1
#   @SHA256_<name>@  the SHA-256 value of <name>, for example
#                    @SHA256_aarch64-apple-darwin@
# A name has letters, digits, "_", and "-". A SHA-256 value has 64
# lowercase hex digits. The script replaces each placeholder and writes
# the result to <output>. The template does not change. The release
# workflow renders the install script and the Homebrew formula with it.
#
# Exit codes:
#   0  the script wrote the output, and the output holds no placeholder
#   1  the template holds no placeholder, a given name has no placeholder
#      in the template, or a placeholder gets no value; the script then
#      writes no output, and stderr names the cause
#   2  a usage error, or the script cannot read the template or write
#      the output
set -eu

usage() {
    echo "usage: render.sh <template> <output> <version> [<name>=<sha256>]..." >&2
    exit 2
}

if [ "$#" -lt 3 ]; then
    usage
fi
template=$1
output=$2
version=$3
shift 3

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
    echo "render: the version $version does not have the form <x>.<y>.<z> or <x>.<y>.<z>-rc.<n>" >&2
    exit 2
fi
for pair in "$@"; do
    if ! matches "$pair" '[A-Za-z0-9_-]+=[0-9a-f]{64}'; then
        echo "render: $pair does not have the form <name>=<64 lowercase hex digits>" >&2
        exit 2
    fi
done
if [ ! -f "$template" ] || [ ! -r "$template" ]; then
    echo "render: cannot read $template" >&2
    exit 2
fi

placeholder='@VERSION@|@SHA256_[A-Za-z0-9_-]+@'
set +e
LC_ALL=C grep -E -q -e "$placeholder" -- "$template"
status=$?
set -e
case $status in
    0) ;;
    1)
        echo "render: $template holds no placeholder" >&2
        exit 1
        ;;
    *)
        echo "render: cannot read $template" >&2
        exit 2
        ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/render.XXXXXX") || {
    echo "render: cannot make a temporary folder" >&2
    exit 2
}
trap 'rm -rf "$work"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# One sed command for each value. The version, the names, and the values
# hold no "|", no "&", and no "\", so the commands need no escape.
printf 's|@VERSION@|%s|g\n' "$version" >"$work/script.sed"
for pair in "$@"; do
    name=${pair%%=*}
    sum=${pair#*=}
    if ! LC_ALL=C grep -F -q -e "@SHA256_${name}@" -- "$template"; then
        echo "render: $template has no placeholder @SHA256_${name}@" >&2
        exit 1
    fi
    printf 's|@SHA256_%s@|%s|g\n' "$name" "$sum" >>"$work/script.sed"
done

if ! LC_ALL=C sed -f "$work/script.sed" -- "$template" >"$work/output"; then
    echo "render: cannot render $template" >&2
    exit 2
fi
set +e
left=$(LC_ALL=C grep -E -n -o -e "$placeholder" -- "$work/output")
status=$?
set -e
case $status in
    0)
        echo "render: these placeholders of $template get no value:" >&2
        printf '%s\n' "$left" >&2
        exit 1
        ;;
    1) ;;
    *)
        echo "render: cannot read the rendered copy of $template" >&2
        exit 2
        ;;
esac
if ! cp -- "$work/output" "$output"; then
    echo "render: cannot write $output" >&2
    exit 2
fi
echo "render: wrote $output from $template"
