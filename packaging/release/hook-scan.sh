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
#   2  a usage error, the script cannot read the binary, or the list
#      of names failed or is empty
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: hook-scan.sh <binary>" >&2
    exit 2
fi
binary=$1
if [ ! -f "$binary" ] || [ ! -r "$binary" ]; then
    printf 'hook-scan: cannot read %s\n' "$binary" >&2
    exit 2
fi

# The hook names, one on each line. A comment line names the feature
# that adds the names below it.
hook_names() {
    sed -e '/^#/d' -e '/^$/d' <<'NAMES'
# test-util of lptr, lptr-cap-terminal, lptr-daemon, and lptr-trust
LPTR_TEST_SERVICE_MANAGER
LPTR_TEST_SERVICE_BUILD
LPTR_TEST_PUT_TREE_HOLD_STEPS
LPTR_TEST_ATTACH_EVENT_LOG
LPTR_TEST_HOLDER_BUILD
LPTR_TEST_HOLDER_RESUME_FAIL
LPTR_TEST_HOLDER_FD_LIST
LPTR_TEST_HOLDER_CLOEXEC_FD
LPTR_TEST_HOLDER_RESUME_SIGTERM
LPTR_TEST_HOLDER_EXEC_HOLD
LPTR_TEST_HOLDER_PADDING_SESSIONS
LPTR_TEST_HOLDER_CHILD_STOP_LATE
LPTR_TEST_HOLDER_PROTOCOL_RANGE
LPTR_TEST_HOLDER_ATTACH_HOLD
LPTR_TEST_HOLDER_ENTRY_FD_LIST
LPTR_TEST_HOLDER_REAP_LATE
LPTR_TEST_TAILCAT_DIAL_HOLD
LPTR_TEST_SLOW_LINK_STATE_SECS
# test-hooks of lptr-cap-files
LPTR_TEST_WALK_READ_ERROR
# close-test-hooks of lptr-transport
LPTR_TEST_SLOW_CLOSE_SECS
# easytier-test-hooks of lptr-transport
LPTR_TEST_EASYTIER_SEED_PORT
LPTR_TEST_EASYTIER_DISABLE_P2P
# the test modules of lptr-cap-agent and lptr-daemon
LPTR_TEST_WARM
LPTR_TEST_GIT_VARIABLES_ROOT
LPTR_TEST_IN_NETNS
# tsnet-test-hooks of lptr-transport: the Go build tag looptier_testhooks.
# The variable and each export of looptier_testhooks.go.
LOOPTIER_TSNET_TEST_START_DELAY_MS
TsnetAcceptHoldArm
TsnetAcceptHoldWait
TsnetAcceptHoldRelease
TsnetDialHoldArm
TsnetDialHoldWait
TsnetDialHoldRelease
TsnetDrainRecheckHoldArm
TsnetDrainRecheckHoldWait
TsnetDrainRecheckHoldRelease
TsnetDeferredCloseHoldArm
TsnetDeferredCloseHoldWait
TsnetDeferredCloseHoldRelease
TsnetDeferredLogCloseHoldArm
TsnetDeferredLogCloseHoldWait
TsnetDeferredLogCloseHoldRelease
TsnetFailNextDeferredClose
TsnetPendingCloseTransfers
TsnetDeferredServerCloses
TsnetServerCloseStarts
TsnetForwardHoldArm
TsnetForwardHoldWait
TsnetForwardHoldRelease
TsnetListenTestRecord
TsnetSendTestConn
TsnetSendShortTestConn
TsnetSendRightsTestConn
TsnetListenProbeRecord
TsnetListenProbeOpenParts
TsnetTrackedListenerCount
TsnetTestConnCleanups
TsnetTestConnCopyExits
TsnetTestConnCleanupTotal
TsnetTestConnCopyExitTotal
TsnetTrackedConnCount
TsnetConnCleanupHoldArm
TsnetConnCleanupHoldWait
TsnetConnCleanupHoldRelease
TsnetTestTrackedConn
TsnetTestReuseConnNumber
TsnetTestDialConn
TsnetTestReuseDialConn
TsnetLastUpCode
TsnetLogFilesCreated
TsnetLogFileCloses
TsnetTrackedPhase
TsnetTestDroppedLogLines
TsnetTestLogLine
TsnetTestNodeLogLine
TsnetTestPeerRekey
TsnetTestRouteDroppedLines
TsnetTestScrubLine
TsnetTestVersion
# tsnet-test-hooks with net-tailcat of lptr-transport: each export of
# looptier_tailcat_testhooks.go.
TailcatTestRelayAcceptHoldArm
TailcatTestRelayAcceptHoldWait
TailcatTestRelayAcceptHoldRelease
TailcatTestRelayStart
TailcatTestRelaySetDown
TailcatTestRelayStop
TailcatTestRelayRestart
TailcatTestClientPing
TailcatTestClientForward
TailcatTestToken
TailcatTestCallHoldArm
TailcatTestCallHoldWait
TailcatTestCallHoldRelease
TailcatTestRunningCalls
TailcatTestPanicNextHandOff
TailcatTestTableSize
TailcatTestRouteLine
TailcatTestDialHoldArm
TailcatTestDialHoldWait
TailcatTestDialHoldRelease
TailcatTestAcceptHoldArm
TailcatTestAcceptHoldWait
TailcatTestAcceptHoldRelease
TailcatTestWaitingCloses
TailcatTestGoroutines
TailcatTestCallOrder
TailcatTestFailNextDrops
TailcatTestKeptConns
TailcatTestForceRelay
TailcatTestHandleLast
# tsnet-test-hooks of lptr-transport: the Rust variables of the cfg flag
# looptier_test_hooks.
LPTR_TEST_TAILCAT_MAP_URL
LPTR_TEST_TAILCAT_NO_PATH_PURPOSE
LPTR_TEST_TAILCAT_RELAY
NAMES
}

# The list must come from a command that passes, and it must hold one
# name or more. With no `-e` argument, grep would take the binary path
# as its pattern and read stdin. An empty search would then pass.
if ! names=$(hook_names); then
    echo "hook-scan: the list of test hook names failed" >&2
    exit 2
fi
if [ -z "$names" ]; then
    echo "hook-scan: the list of test hook names is empty" >&2
    exit 2
fi

# Each name becomes one `-e` argument of grep. A name holds no space and
# no glob character, so the split of the list is safe. The binary path
# stays in `binary`.
set --
for name in $names; do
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
        printf 'hook-scan: %s holds none of the %s test hook names\n' "$binary" "$count"
        exit 0
        ;;
    *)
        printf 'hook-scan: cannot read %s\n' "$binary" >&2
        exit 2
        ;;
esac
printf '%s\n' "$found" | LC_ALL=C sort -u | while IFS= read -r name; do
    printf 'hook-scan: %s holds the test hook name %s\n' "$binary" "$name" >&2
done
exit 1
