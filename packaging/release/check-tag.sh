#!/bin/sh
# Check a release tag against the workspace version and the change log.
#
# Usage: check-tag.sh [--print-section] <tag> <Cargo.toml> <CHANGELOG.md>
#
# A release tag has the form v<version>. A pre-release tag has the form
# v<version>-rc.<n>. The version has three numbers with dots between them.
# The tag without the v must equal the package version in the
# [workspace.package] table of Cargo.toml. CHANGELOG.md must hold a
# section for that version. The heading of the section is "## [<version>]",
# alone or with " - " and a date after it. The section ends at the next
# "## " heading or at a link reference line. The release workflow runs this
# script before any upload.
#
# --print-section prints the text of the section on stdout and nothing
# else. The text has no heading line, and no blank line at its start or at
# its end. The release text starts with this text.
#
# Exit codes:
#   0  the tag equals the version, and the section exists and holds text
#   1  the tag has another form, the tag and the version differ, or the
#      section is missing or empty. stderr names the cause and the values.
#   2  a usage error, or the script cannot read a file or the package
#      version
set -eu

usage() {
    echo "usage: check-tag.sh [--print-section] <tag> <Cargo.toml> <CHANGELOG.md>" >&2
    exit 2
}

print_section=false
if [ "$#" -ge 1 ] && [ "$1" = --print-section ]; then
    print_section=true
    shift
fi
if [ "$#" -ne 3 ]; then
    usage
fi
tag=$1
manifest=$2
changelog=$3
case $tag in
    -*) usage ;;
esac
for file in "$manifest" "$changelog"; do
    if [ ! -f "$file" ] || [ ! -r "$file" ]; then
        printf 'check-tag: cannot read %s\n' "$file" >&2
        exit 2
    fi
done

# grep -x reads each line alone. A tag with a newline could then pass
# with one good line, so such a tag fails first.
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
    printf 'check-tag: the tag %s does not have the form v<version> or v<version>-rc.<n>\n' "$tag" >&2
    exit 1
fi
tag_version=${tag#v}

# The version line of the [workspace.package] table. A line that starts
# with "[" starts the next table.
if ! version=$(awk '
    /^[[:space:]]*\[/ {
        in_table = ($0 ~ /^[[:space:]]*\[workspace\.package\][[:space:]]*(#.*)?$/)
        next
    }
    in_table && /^[[:space:]]*version[[:space:]]*=[[:space:]]*"/ {
        line = $0
        sub(/^[^"]*"/, "", line)
        sub(/".*$/, "", line)
        print line
        exit
    }
' "$manifest"); then
    printf 'check-tag: cannot read the package version of %s\n' "$manifest" >&2
    exit 2
fi
if [ -z "$version" ]; then
    printf 'check-tag: %s has no version in its [workspace.package] table\n' "$manifest" >&2
    exit 2
fi
if [ "$tag_version" != "$version" ]; then
    printf 'check-tag: the tag %s names version %s, but the workspace version is %s\n' "$tag" "$tag_version" "$version" >&2
    exit 1
fi

# awk exits 3 when it finds no heading and 4 when the section has no text.
# It reads the version from the environment: -v would change a backslash.
set +e
section=$(SECTION_VERSION=$version awk '
    BEGIN { heading = "## [" ENVIRON["SECTION_VERSION"] "]" }
    found && (/^## / || /^\[[^]]*\]: /) { exit }
    found {
        if ($0 ~ /^[[:space:]]*$/) {
            if (started) {
                blank++
            }
            next
        }
        for (; blank > 0; blank--) {
            print ""
        }
        print
        started = 1
        next
    }
    index($0, heading) == 1 {
        rest = substr($0, length(heading) + 1)
        if (rest == "" || rest ~ /^ - /) {
            found = 1
        }
    }
    END {
        if (!found) {
            exit 3
        }
        if (!started) {
            exit 4
        }
    }
' "$changelog")
status=$?
set -e
case $status in
    0) ;;
    3)
        printf 'check-tag: %s has no section "## [%s]"\n' "$changelog" "$version" >&2
        exit 1
        ;;
    4)
        printf 'check-tag: the section "## [%s]" of %s is empty\n' "$version" "$changelog" >&2
        exit 1
        ;;
    *)
        printf 'check-tag: cannot read %s\n' "$changelog" >&2
        exit 2
        ;;
esac

if [ "$print_section" = true ]; then
    printf '%s\n' "$section"
else
    printf 'check-tag: the tag %s equals the workspace version, and %s has its section\n' "$tag" "$changelog"
fi
