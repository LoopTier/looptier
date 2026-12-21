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
# the result to <output>. The template does not change, so the output
# must not be the template. A name must not occur twice. The script
# writes the temporary file <output>.tmp and then moves it into place.
# That path must not exist before the write, as a file or as a link.
# The release workflow renders the install script and the Homebrew
# formula with it.
#
# Exit codes:
#   0  the script wrote the output, and the output holds no placeholder
#   1  the template holds no placeholder, or a given name has no
#      placeholder in the template. Or a placeholder gets no value. The
#      script then writes no output, and stderr names the cause.
#   2  a usage error, the output is the template, the path
#      <output>.tmp exists, or the script cannot read the template or
#      write the output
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
    printf 'render: the version %s does not have the form <x>.<y>.<z> or <x>.<y>.<z>-rc.<n>\n' "$version" >&2
    exit 2
fi
# The names so far, each between two newlines.
names=$nl
for pair in "$@"; do
    if ! matches "$pair" '[A-Za-z0-9_-]+=[0-9a-f]{64}'; then
        printf 'render: %s does not have the form <name>=<64 lowercase hex digits>\n' "$pair" >&2
        exit 2
    fi
    name=${pair%%=*}
    case $names in
        *"$nl$name$nl"*)
            printf 'render: the name %s is given twice\n' "$name" >&2
            exit 2
            ;;
    esac
    names=$names$name$nl
done
if [ ! -f "$template" ] || [ ! -r "$template" ]; then
    printf 'render: cannot read %s\n' "$template" >&2
    exit 2
fi
# POSIX does not define -ef. dash, bash, and the BusyBox sh have it. The
# sh of Ubuntu and of macOS that run this script have it too.
# shellcheck disable=SC3013
if [ "$output" -ef "$template" ]; then
    printf 'render: the output %s is the template %s\n' "$output" "$template" >&2
    exit 2
fi
# The temporary file must not replace a file that exists, such as the
# template.
if [ -e "$output.tmp" ] || [ -L "$output.tmp" ]; then
    printf 'render: the temporary path %s exists\n' "$output.tmp" >&2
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
        printf 'render: %s holds no placeholder\n' "$template" >&2
        exit 1
        ;;
    *)
        printf 'render: cannot read %s\n' "$template" >&2
        exit 2
        ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/render.XXXXXX") || {
    echo "render: cannot make a temporary folder" >&2
    exit 2
}
# The temporary file beside the output, while it exists.
partial=
trap 'rm -rf "$work"; [ -z "$partial" ] || rm -f -- "$partial"' EXIT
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
        printf 'render: %s has no placeholder @SHA256_%s@\n' "$template" "$name" >&2
        exit 1
    fi
    printf 's|@SHA256_%s@|%s|g\n' "$name" "$sum" >>"$work/script.sed"
done

if ! LC_ALL=C sed -f "$work/script.sed" -- "$template" >"$work/output"; then
    printf 'render: cannot render %s\n' "$template" >&2
    exit 2
fi
set +e
left=$(LC_ALL=C grep -E -n -o -e "$placeholder" -- "$work/output")
status=$?
set -e
case $status in
    0)
        printf 'render: these placeholders of %s get no value:\n' "$template" >&2
        printf '%s\n' "$left" >&2
        exit 1
        ;;
    1) ;;
    *)
        printf 'render: cannot read the rendered copy of %s\n' "$template" >&2
        exit 2
        ;;
esac
partial=$output.tmp
if ! cp -- "$work/output" "$partial" || ! mv -f -- "$partial" "$output"; then
    printf 'render: cannot write %s\n' "$output" >&2
    exit 2
fi
partial=
printf 'render: wrote %s from %s\n' "$output" "$template"
