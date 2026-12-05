#!/bin/sh
# Install lptr from a LoopTier release.
#
# Usage:
#   curl -fsSL https://github.com/LoopTier/looptier/releases/latest/download/install.sh | sh
#   sh install.sh [--version <version>]
#
# The script selects the release archive of this system and processor. It
# downloads the archive and the checksum file SHA256SUMS of the version into
# a new temporary folder. It checks the SHA-256 value of the archive before it
# unpacks the archive or runs a part of it. It unpacks lptr, the manual page,
# and the three completion scripts, and it starts "lptr --version" one time.
# It puts lptr into the install folder with one rename, and it copies the
# completion scripts and the manual page below the home. It then runs
# "lptr service upgrade" of the new file.
# The script needs no root right and no compiler. It edits no shell file.
#
# With no option, the script installs the version that it holds. The release
# workflow writes that version into the copy of each release.
#
# Variables:
#   LPTR_VERSION           the version to install; --version takes priority
#   LPTR_INSTALL_DIR       the install folder; the default is ~/.local/bin
#   XDG_DATA_HOME          the data folder; the default is ~/.local/share.
#                          The script ignores a path that does not start
#                          with /.
#   LPTR_INSTALL_BASE_URL  the address that holds the folder v<version> of
#                          each release; the default is the release download
#                          address of the repository. It must start with
#                          https://. The tests of the script set it.
#
# Exit codes:
#   1      a stop: the line on stderr gives the reason. A stop before the
#          first rename puts no file below the home, and an installed lptr
#          keeps its bytes. A rename of a completion script or of the manual
#          page comes after the rename of lptr. If it fails, the script
#          stops, and the new lptr stays.
#   other  the exit code of "lptr service upgrade" after the install
#
# All code is in one { ... } group. The call of main is the last command of
# the group, and the closing brace is the last line of the file. A shell
# reads the full group before it runs a command of it. So a copy that the
# download cut short has a syntax error, and it runs nothing. A copy without
# only the last line end holds each command, so it runs as the full copy.

{
# Print one reason line and stop with exit 1. The exit trap removes the
# temporary files.
stop() {
    printf 'install.sh: %s\n' "$1" >&2
    exit 1
}

# Remove the temporary folder and each temporary file beside a target.
# The exit trap calls this function, so shellcheck sees no caller. The
# function ignores HUP, INT, and TERM, so a second signal does not stop it
# early.
# shellcheck disable=SC2317
cleanup() {
    trap '' HUP INT TERM
    for leftover in "$staged" "$part_bin" "$part_bash" "$part_fish" "$part_zsh" "$part_man"; do
        if [ -n "$leftover" ]; then
            rm -f -- "$leftover"
        fi
    done
    if [ -n "$work" ]; then
        rm -rf -- "$work"
    fi
}

# Read the options and the variables. Set version, install_dir, data_dir,
# and base.
parse_args() {
    version=${LPTR_VERSION:-}
    while [ "$#" -gt 0 ]; do
        case $1 in
            --version)
                if [ "$#" -lt 2 ]; then
                    stop "the option --version needs a version"
                fi
                version=$2
                shift 2
                ;;
            *)
                stop "unknown argument $1; usage: install.sh [--version <version>]"
                ;;
        esac
    done
    if [ -z "$version" ]; then
        # The release workflow replaces the placeholder in this line.
        version='@VERSION@'
        case $version in
            *@*) stop "this copy of the script holds no release version; give --version <version>" ;;
        esac
    fi
    # The version goes into an address and into file names, so it must have
    # the form of a release tag without the "v".
    case $version in
        *"$nl"*) stop "the version must have the form <x>.<y>.<z> or <x>.<y>.<z>-rc.<n>" ;;
    esac
    if ! printf '%s\n' "$version" | grep -E -x -q '[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?'; then
        stop "the version $version does not have the form <x>.<y>.<z> or <x>.<y>.<z>-rc.<n>"
    fi

    if [ -z "${HOME:-}" ]; then
        stop "HOME is not set"
    fi
    case $HOME in
        /*) ;;
        *) stop "HOME is $HOME; it must start with /" ;;
    esac
    install_dir=${LPTR_INSTALL_DIR:-$HOME/.local/bin}
    case $install_dir in
        /*) ;;
        *) install_dir=$PWD/$install_dir ;;
    esac
    while :; do
        case $install_dir in
            ?*/) install_dir=${install_dir%/} ;;
            *) break ;;
        esac
    done
    # The XDG Base Directory rule: a relative path in XDG_DATA_HOME is
    # ignored, and the default applies.
    data_dir=${XDG_DATA_HOME:-}
    case $data_dir in
        /*) ;;
        *) data_dir=$HOME/.local/share ;;
    esac

    base=${LPTR_INSTALL_BASE_URL:-https://github.com/LoopTier/looptier/releases/download}
    case $base in
        https://*) ;;
        *) stop "LPTR_INSTALL_BASE_URL must start with https://" ;;
    esac
    base=${base%/}
}

# Find each tool that the script needs. Set hash_tool.
need_tools() {
    for tool in curl tar mktemp grep; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            stop "the tool $tool is missing; install it and run the script again"
        fi
    done
    if command -v sha256sum >/dev/null 2>&1; then
        hash_tool=sha256sum
    elif command -v shasum >/dev/null 2>&1; then
        hash_tool=shasum
    else
        stop "the tool sha256sum or shasum is missing; install one and run the script again"
    fi
}

# Select the archive from the system and the processor. Set os and target.
detect_target() {
    os=$(uname -s)
    cpu=$(uname -m)
    case $os in
        Linux)
            case $cpu in
                x86_64) target=x86_64-unknown-linux-gnu ;;
                aarch64)
                    # A 64-bit kernel can run a system of 32-bit programs.
                    # uname then names aarch64, but only the armv7 file
                    # runs. getconf of the system gives the word size of its
                    # programs.
                    case $(getconf LONG_BIT 2>/dev/null) in
                        64) target=aarch64-unknown-linux-gnu ;;
                        32) target=armv7-unknown-linux-gnueabihf ;;
                        *) stop "the script cannot tell if the programs of this system are 32-bit or 64-bit: getconf LONG_BIT gives no 32 or 64" ;;
                    esac
                    ;;
                armv7l) target=armv7-unknown-linux-gnueabihf ;;
                *) stop "no release archive exists for the processor $cpu on Linux" ;;
            esac
            ;;
        Darwin)
            case $cpu in
                arm64) target=aarch64-apple-darwin ;;
                x86_64)
                    # A shell under Rosetta sees x86_64 on Apple silicon.
                    # sysctl names the real processor. A short PATH can
                    # lack /usr/sbin, the folder of sysctl on macOS.
                    sysctl_tool=/usr/sbin/sysctl
                    if command -v sysctl >/dev/null 2>&1; then
                        sysctl_tool=sysctl
                    fi
                    case $("$sysctl_tool" hw.optional.arm64 2>/dev/null) in
                        *": 1") target=aarch64-apple-darwin ;;
                        *) target=x86_64-apple-darwin ;;
                    esac
                    ;;
                *) stop "no release archive exists for the processor $cpu on macOS" ;;
            esac
            ;;
        *)
            stop "no release archive exists for the system $os"
            ;;
    esac
}

# Return 0 when the version $1 is at least $2.$3. Compare the first two
# numbers. Return 2 when $1 does not start with numbers.
version_at_least() {
    case $1 in
        *.*)
            have_major=${1%%.*}
            have_rest=${1#*.}
            have_minor=${have_rest%%.*}
            ;;
        *)
            have_major=$1
            have_minor=0
            ;;
    esac
    case $have_major in
        '' | *[!0-9]*) return 2 ;;
    esac
    case $have_minor in
        '' | *[!0-9]*) return 2 ;;
    esac
    if [ "$have_major" -ne "$2" ]; then
        [ "$have_major" -gt "$2" ]
        return
    fi
    [ "$have_minor" -ge "$3" ]
}

# Stop on a glibc below 2.35, on a system with no glibc, and on macOS below
# 13. The release files of Linux need glibc 2.35; those of macOS need 13.0.
check_floor() {
    case $os in
        Linux)
            if ! command -v ldd >/dev/null 2>&1; then
                stop "ldd is missing, so the script cannot read the glibc version; lptr needs glibc 2.35 or later"
            fi
            ldd_text=$(ldd --version 2>&1)
            case $ldd_text in
                *musl*) stop "this system has the musl C library; lptr needs glibc 2.35 or later" ;;
            esac
            # The first line of glibc ends in its version, such as
            # "ldd (Debian GLIBC 2.41-12) 2.41".
            first_line=${ldd_text%%"$nl"*}
            glibc=${first_line##* }
            version_at_least "$glibc" 2 35
            case $? in
                0) ;;
                1) stop "this system has glibc $glibc; lptr needs glibc 2.35 or later" ;;
                *) stop "ldd names no glibc version; lptr needs glibc 2.35 or later" ;;
            esac
            ;;
        Darwin)
            macos=$(sw_vers -productVersion 2>/dev/null)
            version_at_least "$macos" 13 0
            case $? in
                0) ;;
                1) stop "this system runs macOS $macos; lptr needs macOS 13 or later" ;;
                *) stop "the script cannot read the macOS version; lptr needs macOS 13 or later" ;;
            esac
            ;;
    esac
}

# Download the address $1 into the file $2. HTTPS only, also after a
# redirect, and an HTTP error fails. The option -q must be the first
# argument: curl then reads no configuration file of the person, so such a
# file cannot turn off the TLS check. A connection that takes more than 30 s
# fails, and so does a transfer below 1024 bytes per second for 60 s. No
# limit applies to the total time, so a slow download that moves goes on.
download() {
    if ! curl -q --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
        --connect-timeout 30 --speed-limit 1024 --speed-time 60 \
        --output "$2" "$1" </dev/null; then
        stop "cannot download $1"
    fi
}

# Print the SHA-256 value of the file $1.
sha256_of() {
    if [ "$hash_tool" = sha256sum ]; then
        hash_line=$(sha256sum <"$1")
    else
        hash_line=$(shasum -a 256 <"$1")
    fi
    printf '%s\n' "${hash_line%% *}"
}

# Compare the SHA-256 value of the archive with its one line in SHA256SUMS.
# The line has the form of sha256sum: the value, a space, a space or "*",
# and the name.
verify() {
    expected=
    lines=0
    while IFS= read -r sums_line || [ -n "$sums_line" ]; do
        sums_name=${sums_line#* }
        sums_name=${sums_name#[ *]}
        if [ "$sums_name" = "$archive" ]; then
            lines=$((lines + 1))
            expected=${sums_line%% *}
        fi
    done <"$work/SHA256SUMS"
    if [ "$lines" -ne 1 ]; then
        stop "SHA256SUMS has $lines lines for $archive, not one"
    fi
    case $expected in
        *[!0-9a-f]*) stop "the line of $archive in SHA256SUMS holds no SHA-256 value" ;;
    esac
    if [ "${#expected}" -ne 64 ]; then
        stop "the line of $archive in SHA256SUMS holds no SHA-256 value"
    fi
    actual=$(sha256_of "$work/$archive")
    if [ "$actual" != "$expected" ]; then
        stop "the SHA-256 value of $archive differs from SHA256SUMS; the script installs nothing"
    fi
}

# Unpack the files of the install. The archive holds one top folder with the
# name of the archive, and each name in the archive is below that folder. The
# script unpacks only the five members that it installs, and each one must be
# a plain file. Set unpacked and new_bin.
unpack() {
    if ! tar -tzf "$work/$archive" >"$work/list"; then
        stop "cannot read the archive $archive"
    fi
    folder=lptr-$version-$target
    while IFS= read -r entry || [ -n "$entry" ]; do
        case $entry in
            */../* | */..) stop "the archive $archive holds a name outside the folder $folder" ;;
            "$folder" | "$folder"/*) ;;
            *) stop "the archive $archive holds a name outside the folder $folder" ;;
        esac
    done <"$work/list"
    members='lptr lptr.1 completions/lptr.bash completions/lptr.fish completions/_lptr'
    for member in $members; do
        if ! grep -F -x -q -e "$folder/$member" "$work/list"; then
            stop "the archive $archive holds no $folder/$member"
        fi
    done
    if ! mkdir "$work/unpack" || ! tar -xzf "$work/$archive" -C "$work/unpack" \
        "$folder/lptr" "$folder/lptr.1" "$folder/completions/lptr.bash" \
        "$folder/completions/lptr.fish" "$folder/completions/_lptr"; then
        stop "cannot unpack the files of the archive $archive"
    fi
    unpacked=$work/unpack/$folder
    for member in $members; do
        if [ -L "$unpacked/$member" ] || [ ! -f "$unpacked/$member" ]; then
            stop "$member in the archive $archive is not a plain file"
        fi
    done
    new_bin=$unpacked/lptr
    if ! chmod 755 "$new_bin"; then
        stop "cannot make lptr executable"
    fi
}

# Start the new lptr one time, before the script changes a file of the
# person. It gets the argument --version and a closed standard input. The
# script does not read the version line. A file that does not start, or
# that exits with another code than 0, stops the script. A temporary folder
# on a file system that forbids programs also makes the start fail, so the
# reason line names the folder and TMPDIR.
check_runs() {
    if ! "$new_bin" --version <&- >/dev/null 2>&1; then
        stop "the new lptr does not run on this system, or the temporary folder $work does not allow programs; you can set TMPDIR to a folder that allows programs; the script installs nothing"
    fi
}

# Copy the file $1 to a new temporary file in the folder $2, with the mode
# $3. The function runs in the main shell. It sets staged to the path of the
# temporary file before the copy starts, so the exit trap can remove the
# file. The caller moves the path to its own variable and renames the file
# later.
stage_file() {
    staged=
    if ! mkdir -p -- "$2"; then
        return 1
    fi
    staged=$(mktemp "$2/.lptr-install.XXXXXX") || return 1
    cp -- "$1" "$staged" && chmod "$3" "$staged"
}

# Copy lptr to a temporary file in the install folder. rename_into_place
# moves it to its name later, with one rename.
place() {
    if ! stage_file "$new_bin" "$install_dir" 755; then
        stop "cannot write lptr in the folder $install_dir"
    fi
    part_bin=$staged
    staged=
}

# Set the folders of the targets. The manual page needs an install folder
# with the name bin. Stop when a target is a folder, or a link to a folder:
# a rename would move the file into it.
check_targets() {
    bash_dir=$data_dir/bash-completion/completions
    fish_dir=$data_dir/fish/vendor_completions.d
    zsh_dir=$data_dir/zsh/site-functions
    man_dir=
    case $install_dir in
        */bin) man_dir=${install_dir%/bin}/share/man/man1 ;;
    esac
    for t in "$install_dir/lptr" "$bash_dir/lptr" "$fish_dir/lptr.fish" "$zsh_dir/_lptr" \
        ${man_dir:+"$man_dir/lptr.1"}; do
        if [ -d "$t" ]; then
            stop "the target $t is a folder; the script installs nothing"
        fi
    done
}

# Copy the completion scripts and the manual page of the archive to
# temporary files in their folders.
place_extras() {
    if ! stage_file "$unpacked/completions/lptr.bash" "$bash_dir" 644; then
        stop "cannot write the bash completion script in the folder $bash_dir"
    fi
    part_bash=$staged
    staged=
    if ! stage_file "$unpacked/completions/lptr.fish" "$fish_dir" 644; then
        stop "cannot write the fish completion script in the folder $fish_dir"
    fi
    part_fish=$staged
    staged=
    if ! stage_file "$unpacked/completions/_lptr" "$zsh_dir" 644; then
        stop "cannot write the zsh completion script in the folder $zsh_dir"
    fi
    part_zsh=$staged
    staged=
    if [ -n "$man_dir" ]; then
        if ! stage_file "$unpacked/lptr.1" "$man_dir" 644; then
            stop "cannot write the manual page in the folder $man_dir"
        fi
        part_man=$staged
        staged=
    fi
}

# Each file is ready. Rename each one into place, lptr first.
rename_into_place() {
    if ! mv -f -- "$part_bin" "$install_dir/lptr"; then
        stop "cannot rename lptr into the folder $install_dir"
    fi
    part_bin=
    printf 'Installed lptr %s at %s\n' "$version" "$install_dir/lptr"
    if ! mv -f -- "$part_bash" "$bash_dir/lptr" ||
        ! mv -f -- "$part_fish" "$fish_dir/lptr.fish" ||
        ! mv -f -- "$part_zsh" "$zsh_dir/_lptr"; then
        stop "cannot rename a completion script into its folder"
    fi
    part_bash=
    part_fish=
    part_zsh=
    if [ -n "$man_dir" ]; then
        if ! mv -f -- "$part_man" "$man_dir/lptr.1"; then
            stop "cannot rename the manual page into the folder $man_dir"
        fi
        part_man=
    else
        printf 'The install folder %s does not have the name bin, so the script writes no manual page.\n' "$install_dir"
    fi
}

# Say when the install folder is not on PATH, and print the line to add.
# Print the line that zsh needs for the completion folder. Edit no file.
path_notice() {
    case ":${PATH:-}:" in
        *":$install_dir:"*) ;;
        *)
            printf 'The folder %s is not on PATH. Add this line to the start file of your shell:\n' "$install_dir"
            # The text $PATH is for the shell of the person, not for this one.
            # shellcheck disable=SC2016
            printf '  export PATH="%s:$PATH"\n' "$install_dir"
            ;;
    esac
    printf 'For zsh, add this line to ~/.zshrc before compinit:\n'
    # The text $fpath is for zsh, not for this shell.
    # shellcheck disable=SC2016
    printf '  fpath=("%s" $fpath)\n' "$zsh_dir"
}

# Run the upgrade step of the new file. Its output shows, and the script
# ends with its exit code. With no installed Service, the step starts
# nothing and names the next step.
run_upgrade_step() {
    printf 'Running: %s service upgrade\n' "$install_dir/lptr"
    "$install_dir/lptr" service upgrade </dev/null
    upgrade_status=$?
}

main() {
    set -u
    nl='
'
    work=
    staged=
    part_bin=
    part_bash=
    part_fish=
    part_zsh=
    part_man=
    trap cleanup EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    need_tools
    parse_args "$@"
    detect_target
    check_floor
    check_targets

    if ! work=$(mktemp -d "${TMPDIR:-/tmp}/lptr-install.XXXXXX"); then
        work=
        stop "cannot make a temporary folder"
    fi
    archive=lptr-$version-$target.tar.gz
    printf 'Downloading lptr %s for %s\n' "$version" "$target"
    download "$base/v$version/$archive" "$work/$archive"
    download "$base/v$version/SHA256SUMS" "$work/SHA256SUMS"
    verify
    unpack
    check_runs
    place
    place_extras
    rename_into_place
    path_notice
    run_upgrade_step
    exit "$upgrade_status"
}

main "$@"
}
