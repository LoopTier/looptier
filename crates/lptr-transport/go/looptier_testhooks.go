//go:build looptier_testhooks

// SPDX-License-Identifier: MIT OR Apache-2.0

// The test hooks of the libtailscale overlay.
//
// The file holds one knob and three observers. A test of the host
// program drives the node lifecycle with them. The Go build tag
// looptier_testhooks keeps the whole file out of a normal build. The
// shipped archive therefore carries none of these symbols.
//
// The build script of lptr-transport passes the tag when the cargo
// feature tsnet-test-hooks is on. The crate turns that feature on for
// its own tests, and for no other build.
//
// The file declares package main, the package of the submodule, so it
// uses the record table of the overlay.
package main

import "C"

import (
	"os"
	"strconv"
	"sync/atomic"
	"time"
)

// testStartDelayEnv names the start delay knob.
const testStartDelayEnv = "LOOPTIER_TSNET_TEST_START_DELAY_MS"

// testStartDelay holds the node in the starting phase for a test.
//
// The value comes from the environment variable
// LOOPTIER_TSNET_TEST_START_DELAY_MS, and the package reads it one
// time at its initialization. A value above zero makes the join wait
// for that many milliseconds before it starts the server. A test of
// the close of a node in the starting phase then needs no timing
// sweep.
//
// Without the variable the delay is zero, and the start runs at once.
// The Go runtime copies the process environment when the c-archive
// loads, so only a value from the process start counts.
var testStartDelay = readTestStartDelay()

// readTestStartDelay reads the start delay knob.
//
// It gives zero for an absent variable. It gives zero for a value
// that is no whole number, and for a value of zero or below.
func readTestStartDelay() time.Duration {
	raw, ok := os.LookupEnv(testStartDelayEnv)
	if !ok {
		return 0
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms <= 0 {
		return 0
	}
	return time.Duration(ms) * time.Millisecond
}

// holdStart holds the node in the starting phase.
//
// The join calls it between the start mark and the start of the
// server. The wait widens the window of that phase for a test.
func holdStart() {
	if testStartDelay > 0 {
		time.Sleep(testStartDelay)
	}
}

// lastUpCode holds the return code of the last join call that
// returned.
var lastUpCode atomic.Int32

// noteUpCode keeps the return code of one join call.
func noteUpCode(rc C.int) {
	lastUpCode.Store(int32(rc))
}

// TsnetLastUpCode reports the return code of the last join call.
//
// The host program maps several codes of the join to one error. The
// code itself is therefore invisible from the other side of the FFI.
// A test of one branch of the join reads the code here.
//
//export TsnetLastUpCode
func TsnetLastUpCode() C.int {
	return C.int(lastUpCode.Load())
}

// logFilesCreated counts the log files that the overlay made.
var logFilesCreated atomic.Int64

// noteLogFileCreated counts one log file of the overlay.
func noteLogFileCreated() {
	logFilesCreated.Add(1)
}

// TsnetLogFilesCreated reports the count of log files that the
// overlay made from a descriptor.
//
// A rejected install must make no file: the caller still owns the
// descriptor. The count is the only evidence of that rule from the
// other side of the FFI.
//
//export TsnetLogFilesCreated
func TsnetLogFilesCreated() C.int {
	return C.int(logFilesCreated.Load())
}

// TsnetTrackedPhase reports the lifecycle phase of the node of sd.
//
// The value is 0 for the created phase, 1 for the starting phase, and
// 2 for the started phase. It is -1 when the record table holds no
// record for sd: the node closed, or it never existed.
//
// A test waits for the exact phase with this observer. A wait on a
// timer instead would pick the phase by luck.
//
//export TsnetTrackedPhase
func TsnetTrackedPhase(sd C.int) C.int {
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	t := trackedNodes.m[sd]
	if t == nil {
		return -1
	}
	return C.int(t.phase)
}
