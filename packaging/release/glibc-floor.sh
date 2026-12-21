#!/bin/sh
# Check the glibc floor of one Linux file or more.
#
# Usage: glibc-floor.sh <floor> <file>...
#
# The floor is a glibc version, for example 2.35. For each file, the
# script reads the version sections with "readelf -V -W". It takes the
# highest GLIBC_<version> name there. That version is the lowest glibc
# that runs the file. The script prints it on stdout, one line for each
# file. The compare is numeric for each part: 2.4 is lower than 2.35.
# The script checks every file, also after a failed one.
#
# The variable READELF names another readelf program. The default is
# readelf. A cross toolchain or a test sets it.
#
# A GLIBC_ name without a version number, such as GLIBC_ABI_DT_RELR or
# GLIBC_PRIVATE, has no compare with the floor. The script names each
# such name on stderr, and the file fails.
#
# Exit codes:
#   0  each file needs the floor or a lower glibc version
#   1  a file needs a version above the floor or a GLIBC_ name without
#      a number. Or the version sections of a file name no glibc version.
#      stderr names the file.
#   2  a usage error, or the script or readelf cannot read a file
set -eu

if [ "$#" -lt 2 ]; then
    echo "usage: glibc-floor.sh <floor> <file>..." >&2
    exit 2
fi
floor=$1
shift
nl='
'
case $floor in
    *"$nl"*) floor_form=bad ;;
    *)
        if printf '%s\n' "$floor" | grep -E -x -q '[0-9]+(\.[0-9]+)*'; then
            floor_form=good
        else
            floor_form=bad
        fi
        ;;
esac
if [ "$floor_form" != good ]; then
    printf 'glibc-floor: the floor %s is not a version such as 2.35\n' "$floor" >&2
    exit 2
fi
readelf=${READELF:-readelf}

# The highest exit code of all files.
result=0
for file in "$@"; do
    if [ ! -f "$file" ] || [ ! -r "$file" ]; then
        printf 'glibc-floor: cannot read %s\n' "$file" >&2
        result=2
        continue
    fi
    if ! sections=$(LC_ALL=C "$readelf" -V -W -- "$file"); then
        printf 'glibc-floor: %s cannot read %s\n' "$readelf" "$file" >&2
        result=2
        continue
    fi
    # awk prints the highest version. It exits 0 at or below the floor
    # and 1 above the floor. It exits 3 when it finds no numbered version.
    # It exits 4 for a name without a number at or below the floor. It names each such
    # name on stderr. awk reads the floor and the file name from the
    # environment: -v would change a backslash.
    set +e
    highest=$(printf '%s\n' "$sections" | FLOOR=$floor FILE=$file awk '
        function compare(a, b,    x, y, n, m, i, p, q) {
            n = split(a, x, ".")
            m = split(b, y, ".")
            for (i = 1; i <= n || i <= m; i++) {
                p = (i <= n) ? x[i] + 0 : 0
                q = (i <= m) ? y[i] + 0 : 0
                if (p < q) {
                    return -1
                }
                if (p > q) {
                    return 1
                }
            }
            return 0
        }
        {
            line = $0
            while (match(line, /GLIBC_[A-Za-z0-9_.]*/)) {
                name = substr(line, RSTART, RLENGTH)
                line = substr(line, RSTART + RLENGTH)
                if (name !~ /^GLIBC_[0-9]+(\.[0-9]+)*$/) {
                    if (!(name in seen)) {
                        seen[name] = 1
                        unknown[++unknowns] = name
                    }
                    continue
                }
                version = substr(name, 7)
                if (highest == "" || compare(version, highest) > 0) {
                    highest = version
                }
            }
        }
        END {
            for (i = 1; i <= unknowns; i++) {
                print "glibc-floor: " ENVIRON["FILE"] " needs " unknown[i] ", a name without a version number" | "cat 1>&2"
            }
            if (highest == "") {
                exit 3
            }
            print highest
            if (compare(highest, ENVIRON["FLOOR"]) > 0) {
                exit 1
            }
            exit (unknowns > 0) ? 4 : 0
        }
    ')
    status=$?
    set -e
    case $status in
        0)
            printf 'glibc-floor: %s needs glibc %s\n' "$file" "$highest"
            ;;
        1)
            printf 'glibc-floor: %s needs glibc %s\n' "$file" "$highest"
            printf 'glibc-floor: %s needs glibc %s, above the floor %s\n' "$file" "$highest" "$floor" >&2
            [ "$result" -ge 1 ] || result=1
            ;;
        3)
            printf 'glibc-floor: the version sections of %s name no glibc version\n' "$file" >&2
            [ "$result" -ge 1 ] || result=1
            ;;
        4)
            printf 'glibc-floor: %s needs glibc %s\n' "$file" "$highest"
            [ "$result" -ge 1 ] || result=1
            ;;
        *)
            printf 'glibc-floor: cannot read the version sections of %s\n' "$file" >&2
            result=2
            ;;
    esac
done
exit "$result"
