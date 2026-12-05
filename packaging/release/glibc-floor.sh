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
# Limit: the script reads the numbered GLIBC_ names only. It ignores
# GLIBC_PRIVATE and other names without a number.
#
# Exit codes:
#   0  each file needs the floor or a lower glibc version
#   1  a file needs a version above the floor, or the version sections
#      of a file name no glibc version; stderr names the file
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
    echo "glibc-floor: the floor $floor is not a version such as 2.35" >&2
    exit 2
fi
readelf=${READELF:-readelf}

# The highest exit code of all files.
result=0
for file in "$@"; do
    if [ ! -f "$file" ] || [ ! -r "$file" ]; then
        echo "glibc-floor: cannot read $file" >&2
        result=2
        continue
    fi
    if ! sections=$(LC_ALL=C "$readelf" -V -W -- "$file"); then
        echo "glibc-floor: $readelf cannot read $file" >&2
        result=2
        continue
    fi
    # awk prints the highest version. It exits 0 at or below the floor,
    # 1 above the floor, and 3 when it finds no version. awk reads the
    # floor from the environment: -v would change a backslash.
    set +e
    highest=$(printf '%s\n' "$sections" | FLOOR=$floor awk '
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
            while (match(line, /GLIBC_[0-9]+(\.[0-9]+)*/)) {
                version = substr(line, RSTART + 6, RLENGTH - 6)
                if (highest == "" || compare(version, highest) > 0) {
                    highest = version
                }
                line = substr(line, RSTART + RLENGTH)
            }
        }
        END {
            if (highest == "") {
                exit 3
            }
            print highest
            exit (compare(highest, ENVIRON["FLOOR"]) > 0) ? 1 : 0
        }
    ')
    status=$?
    set -e
    case $status in
        0)
            echo "glibc-floor: $file needs glibc $highest"
            ;;
        1)
            echo "glibc-floor: $file needs glibc $highest"
            echo "glibc-floor: $file needs glibc $highest, above the floor $floor" >&2
            [ "$result" -ge 1 ] || result=1
            ;;
        3)
            echo "glibc-floor: the version sections of $file name no glibc version" >&2
            [ "$result" -ge 1 ] || result=1
            ;;
        *)
            echo "glibc-floor: cannot read the version sections of $file" >&2
            result=2
            ;;
    esac
done
exit "$result"
