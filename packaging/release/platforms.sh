# shellcheck shell=sh
# The platform name of each build target of a release.
#
# The scripts of this folder read this file with ".". It is no program.
#
# A build target has a Rust target name. A name that a user sees has the
# platform name. This covers the archive, its folder, and the lines of
# SHA256SUMS. It also covers the addresses of the Homebrew formula and the
# release text. install.sh holds its own choice, because a user downloads
# that file alone.

# Print the platform name of the build target $1.
platform_of() {
    case $1 in
        x86_64-unknown-linux-gnu) echo linux-x86_64 ;;
        aarch64-unknown-linux-gnu) echo linux-aarch64 ;;
        armv7-unknown-linux-gnueabihf) echo linux-armv7 ;;
        aarch64-apple-darwin) echo macos-aarch64 ;;
        x86_64-apple-darwin) echo macos-x86_64 ;;
        *)
            printf 'platforms: the target %s has no platform name\n' "$1" >&2
            return 1
            ;;
    esac
}
