#!/bin/sh
# Check the minimum macOS version of one Mach-O file or more.
#
# Usage: macos-floor.sh <minimum> <file>...
#
# The minimum is a macOS version, for example 13.0. For each file, the
# script reads the load commands with "otool -l". Each Mach-O image of the
# file must hold exactly one LC_BUILD_VERSION command with the platform 1
# (macOS).
# Its "minos" value must equal the minimum. The compare is numeric for
# each part, so 13 equals 13.0. The script prints the value of each image
# on stdout. It checks every file, also after a failed one. The release
# workflow runs it on a macOS runner.
#
# The form of the otool lines comes from two sources:
#   - cctools, otool/ofile_print.c: print_build_version_command and
#     print_version_xyz;
#   - LLVM 19.1.7, llvm/tools/llvm-objdump/MachODump.cpp:
#     PrintBuildVersionLoadCommand.
# Without -v, both print "platform <number>" and "minos <x>.<y>[.<z>]".
# Each image starts with the line "Load command 0".
#
# The variable OTOOL names another otool program. The default is otool.
#
# Limit: otool shows one image of a universal file by default. The
# release files hold one image each.
#
# Exit codes:
#   0  each image of each file names the minimum
#   1  an image names another minimum or another platform. Or an image
#      has no LC_BUILD_VERSION command or more than one. stderr names the
#      file.
#   2  a usage error, the script or otool cannot read a file, or otool
#      shows no load command
set -eu

if [ "$#" -lt 2 ]; then
    echo "usage: macos-floor.sh <minimum> <file>..." >&2
    exit 2
fi
minimum=$1
shift
nl='
'
case $minimum in
    *"$nl"*) minimum_form=bad ;;
    *)
        if printf '%s\n' "$minimum" | grep -E -x -q '[0-9]+(\.[0-9]+)*'; then
            minimum_form=good
        else
            minimum_form=bad
        fi
        ;;
esac
if [ "$minimum_form" != good ]; then
    printf 'macos-floor: the minimum %s is not a version such as 13.0\n' "$minimum" >&2
    exit 2
fi
otool=${OTOOL:-otool}

# The highest exit code of all files.
result=0
for file in "$@"; do
    if [ ! -f "$file" ] || [ ! -r "$file" ]; then
        printf 'macos-floor: cannot read %s\n' "$file" >&2
        result=2
        continue
    fi
    # otool takes a path that starts with "-" as an option.
    case $file in
        -*) path=./$file ;;
        *) path=$file ;;
    esac
    # otool can exit 0 for a file that is not Mach-O. awk then finds no
    # load command and exits 3.
    if ! commands=$(LC_ALL=C "$otool" -l "$path"); then
        printf 'macos-floor: %s cannot read %s\n' "$otool" "$file" >&2
        result=2
        continue
    fi
    # awk prints one line for each image and exits 0, 1, or 3. It reads
    # the minimum and the file name from the environment: -v would
    # change a backslash.
    set +e
    printf '%s\n' "$commands" | MINIMUM=$minimum FILE=$file awk '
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
        /^Load command 0$/ { images++ }
        /^Load command [0-9]+$/ { in_build = 0; next }
        $1 == "cmd" {
            in_build = ($2 == "LC_BUILD_VERSION")
            if (in_build) {
                builds++
                count[images]++
            }
            next
        }
        in_build && $1 == "platform" { platform[builds] = $2 }
        in_build && $1 == "minos" { minos[builds] = $2 }
        END {
            file = ENVIRON["FILE"]
            want = ENVIRON["MINIMUM"]
            if (images == 0) {
                print "macos-floor: otool shows no load command of " file | "cat 1>&2"
                exit 3
            }
            failed = 0
            for (i = 1; i <= images; i++) {
                if (count[i] != 1) {
                    print "macos-floor: " file ", image " i ", has " (count[i] + 0) " LC_BUILD_VERSION commands, not 1" | "cat 1>&2"
                    failed = 1
                }
            }
            for (i = 1; i <= builds; i++) {
                print "macos-floor: " file " names the platform " platform[i] " and the minimum macOS " minos[i]
                if (platform[i] != "1") {
                    print "macos-floor: " file " names the platform " platform[i] ", not 1 (macOS)" | "cat 1>&2"
                    failed = 1
                } else if (minos[i] == "" || compare(minos[i], want) != 0) {
                    print "macos-floor: " file " names the minimum macOS " minos[i] ", not " want | "cat 1>&2"
                    failed = 1
                }
            }
            exit failed
        }
    '
    status=$?
    set -e
    case $status in
        0) ;;
        1) [ "$result" -ge 1 ] || result=1 ;;
        3) result=2 ;;
        *)
            printf 'macos-floor: cannot read the load commands of %s\n' "$file" >&2
            result=2
            ;;
    esac
done
exit "$result"
