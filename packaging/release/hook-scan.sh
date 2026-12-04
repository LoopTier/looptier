#!/bin/sh
# Search one binary for each test hook name.
#
# Usage: hook-scan.sh <binary>
#
# A test feature of the workspace adds test hooks to a build. Each hook
# has a name that no other build holds: the name of its variable or of
# its Go function. A release build must hold none of these names. The
# release workflow runs this script on each binary before the upload.
#
# Exit codes:
#   0  the binary holds no hook name
#   1  the binary holds a hook name; stderr names each one
#   2  a usage error, or the script cannot read the binary
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: hook-scan.sh <binary>" >&2
    exit 2
fi
binary=$1
if [ ! -f "$binary" ] || [ ! -r "$binary" ]; then
    echo "hook-scan: cannot read $binary" >&2
    exit 2
fi

# The hook names, one on each line. A comment line names the feature
# that adds the names below it.
hook_names() {
    sed -e '/^#/d' -e '/^$/d' <<'NAMES'
# test-util of lptr, lptr-cap-terminal, and lptr-trust
LPTR_TEST_SERVICE_MANAGER
LPTR_TEST_PUT_TREE_HOLD_STEPS
LPTR_TEST_ATTACH_EVENT_LOG
LPTR_TEST_HOLDER_BUILD
LPTR_TEST_HOLDER_RESUME_FAIL
LPTR_TEST_HOLDER_FD_LIST
LPTR_TEST_HOLDER_RESUME_SIGTERM
LPTR_TEST_HOLDER_EXEC_HOLD
LPTR_TEST_HOLDER_PADDING_SESSIONS
LPTR_TEST_HOLDER_CHILD_STOP_LATE
LPTR_TEST_HOLDER_PROTOCOL_RANGE
LPTR_TEST_SLOW_LINK_STATE_SECS
# test-hooks of lptr-cap-files
LPTR_TEST_WALK_READ_ERROR
# close-test-hooks of lptr-transport
LPTR_TEST_SLOW_CLOSE_SECS
# easytier-test-hooks of lptr-transport
LPTR_TEST_EASYTIER_SEED_PORT
LPTR_TEST_EASYTIER_DISABLE_P2P
# tsnet-test-hooks of lptr-transport: the Go build tag looptier_testhooks
LOOPTIER_TSNET_TEST_START_DELAY_MS
TsnetAcceptHoldArm
TsnetListenTestRecord
NAMES
}

# Each name becomes one `-e` argument of grep. A name holds no space, so
# the split of the list is safe. The binary path stays in `binary`.
set --
for name in $(hook_names); do
    set -- "$@" -e "$name"
done
count=$(($# / 2))
# grep exits 0 for a found name, 1 for none, and 2 for an error.
set +e
found=$(LC_ALL=C grep -a -o -F "$@" -- "$binary")
status=$?
set -e
case $status in
    0) ;;
    1)
        echo "hook-scan: $binary holds none of the $count test hook names"
        exit 0
        ;;
    *)
        echo "hook-scan: cannot read $binary" >&2
        exit 2
        ;;
esac
printf '%s\n' "$found" | LC_ALL=C sort -u | while IFS= read -r name; do
    echo "hook-scan: $binary holds the test hook name $name" >&2
done
exit 1
