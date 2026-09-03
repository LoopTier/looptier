//go:build looptier_testhooks

// SPDX-License-Identifier: MIT OR Apache-2.0

// The test hooks of the libtailscale overlay.
//
// The file holds the knobs, the observers, and the counters of a
// test. A test of the host program drives the node lifecycle, the
// listener path, and the connections with them. The Go build tag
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

//#include "errno.h"
import "C"

import (
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"tailscale.com/tsnet"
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

// acceptHold holds one accept call inside the window between the
// duplicate of the receive end and the receive call.
//
// The upstream accept path leaves that window open on the descriptor
// number of the host program. A test of the window needs the accept
// call at that exact point. A wait on a timer would pick the point by
// luck.
type acceptHold struct {
	// reached closes when an accept call enters the hold.
	reached chan struct{}
	// release closes when the test lets the accept call go on.
	release chan struct{}
	// once keeps the close of release to one call.
	once sync.Once
}

// acceptHoldBound is the longest time that the hold keeps one accept
// call.
//
// A test that fails between the arm and the release leaves the accept
// call in the hold. The bound gives that call its thread back, so the
// test binary ends.
const acceptHoldBound = 30 * time.Second

// acceptHoldState holds the armed hold of the process.
var acceptHoldState struct {
	mu sync.Mutex
	// hold is the hold of the last arm, or nil.
	hold *acceptHold
	// armed reports that the hold still waits for an accept call.
	armed bool
}

// holdAccept holds one accept call until the test releases it.
//
// The call goes on at once while no test holds the hook. The first
// accept call takes the arm away, so a test that fails after the arm
// holds no later call.
func holdAccept() {
	acceptHoldState.mu.Lock()
	if !acceptHoldState.armed {
		acceptHoldState.mu.Unlock()
		return
	}
	acceptHoldState.armed = false
	h := acceptHoldState.hold
	acceptHoldState.mu.Unlock()

	close(h.reached)
	select {
	case <-h.release:
	case <-time.After(acceptHoldBound):
	}
}

// TsnetAcceptHoldArm holds the next accept call in the window.
//
//export TsnetAcceptHoldArm
func TsnetAcceptHoldArm() C.int {
	acceptHoldState.mu.Lock()
	defer acceptHoldState.mu.Unlock()
	acceptHoldState.hold = &acceptHold{
		reached: make(chan struct{}),
		release: make(chan struct{}),
	}
	acceptHoldState.armed = true
	return 0
}

// TsnetAcceptHoldWait waits until an accept call enters the hold.
//
// It returns 1 when the call arrived inside boundMs milliseconds, and
// 0 when it did not.
//
//export TsnetAcceptHoldWait
func TsnetAcceptHoldWait(boundMs C.int) C.int {
	acceptHoldState.mu.Lock()
	h := acceptHoldState.hold
	acceptHoldState.mu.Unlock()
	if h == nil {
		return 0
	}
	select {
	case <-h.reached:
		return 1
	case <-time.After(time.Duration(boundMs) * time.Millisecond):
		return 0
	}
}

// TsnetAcceptHoldRelease lets the held accept call go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TsnetAcceptHoldRelease
func TsnetAcceptHoldRelease() C.int {
	acceptHoldState.mu.Lock()
	h := acceptHoldState.hold
	acceptHoldState.hold = nil
	acceptHoldState.armed = false
	acceptHoldState.mu.Unlock()
	if h == nil {
		return C.EBADF
	}
	h.once.Do(func() { close(h.release) })
	return 0
}

// TsnetListenTestRecord builds one listener record without a tailnet
// listener.
//
// The record holds the same socket pair, the same duplicate, and the
// same closed flag as the record of TsnetListenTracked. It carries no
// accept loop, so a test feeds it with TsnetSendTestConn. A test of
// the accept path then needs no control server and no tailnet.
//
// The node of the record never starts. It carries the error record of
// the accept path only.
//
// It returns 0 on success and -1 for a failed socket pair.
//
//export TsnetListenTestRecord
func TsnetListenTestRecord(listenerOut *C.int) C.int {
	s := &server{s: &tsnet.Server{}}
	_, rc := newTrackedListener(s, nil, listenerOut)
	return rc
}

// TsnetSendTestConn sends one descriptor through the listener ld.
//
// The function mirrors the send step of the accept loop. It sends the
// descriptor to the host program, and it then closes its own copy.
// The caller therefore gives the descriptor away with the call.
//
// It returns 0 on success, EBADF for an unknown listener, and -1 for
// a failed send.
//
//export TsnetSendTestConn
func TsnetSendTestConn(ld C.int, fd C.int) C.int {
	trackedListeners.mu.Lock()
	l := trackedListeners.m[ld]
	trackedListeners.mu.Unlock()
	defer syscall.Close(int(fd))
	if l == nil {
		return C.EBADF
	}
	if !sendConnFd(l, fd) {
		return -1
	}
	return 0
}

// TsnetTrackedListenerCount reports the count of listener records of
// the overlay.
//
// A record enters the table at the listen and leaves it at the
// retirement. A count above the value from before a close names a
// listener without an owner.
//
//export TsnetTrackedListenerCount
func TsnetTrackedListenerCount() C.int {
	trackedListeners.mu.Lock()
	defer trackedListeners.mu.Unlock()
	return C.int(len(trackedListeners.m))
}

// connCleanups counts the cleanup of each connection of the overlay.
//
// The key is the id of the connection record. A test reads the count
// of one connection, so a connection of another path cannot move that
// value.
var connCleanups struct {
	mu sync.Mutex
	m  map[uint64]int
}

// noteConnCleanup counts one cleanup of the connection id.
func noteConnCleanup(id uint64) {
	connCleanups.mu.Lock()
	defer connCleanups.mu.Unlock()
	if connCleanups.m == nil {
		connCleanups.m = map[uint64]int{}
	}
	connCleanups.m[id]++
}

// TsnetTestConnCleanups reports the cleanup count of one connection.
//
// The cleanup closes the Go end of the socket pair and the accepted
// connection. It must run one time for one connection. The count is
// the only evidence of that rule from the other side of the FFI.
//
//export TsnetTestConnCleanups
func TsnetTestConnCleanups(id C.ulonglong) C.int {
	connCleanups.mu.Lock()
	defer connCleanups.mu.Unlock()
	return C.int(connCleanups.m[uint64(id)])
}

// pendingTestConn holds the C end of the last connection of a test.
//
// The accept loop closes that end after the send. The hook below
// keeps it open instead, so the receive of the host program lands on
// another number.
var pendingTestConn struct {
	mu   sync.Mutex
	fd   C.int
	held bool
}

// testReuseTries bounds the search for the free descriptor number.
const testReuseTries = 64

// TsnetTestTrackedConn builds one connection of the accept path and
// sends it through the listener ld.
//
// The function mirrors the accept loop with one difference: it keeps
// the C end of the connection open. The receive of the host program
// therefore lands on another number. The upstream table cannot hold
// that order.
//
// A socket pair stands for the connection of the tailnet. The
// function gives the far end of that pair to the caller. A read of
// that end reports the close of the connection. The caller closes it.
//
// The function writes the id of the connection record into idOut. The
// caller reads the cleanup count of that id.
//
// It returns 0 on success, EBADF for an unknown listener, and -1 for
// a failed pair or a failed send.
//
//export TsnetTestTrackedConn
func TsnetTestTrackedConn(ld C.int, peerOut *C.int, idOut *C.ulonglong) C.int {
	trackedListeners.mu.Lock()
	l := trackedListeners.m[ld]
	trackedListeners.mu.Unlock()
	if l == nil {
		return C.EBADF
	}

	fds, err := syscall.Socketpair(syscall.AF_LOCAL, syscall.SOCK_STREAM, 0)
	if err != nil {
		return -1
	}
	// FileConn duplicates the descriptor, so the file closes here.
	file := os.NewFile(uintptr(fds[0]), "looptier-test-conn")
	netConn, err := net.FileConn(file)
	file.Close()
	if err != nil {
		syscall.Close(fds[1])
		return -1
	}

	var connFd C.int
	c, err := newTrackedConn(netConn, &connFd)
	if err != nil {
		netConn.Close()
		syscall.Close(fds[1])
		return -1
	}
	if !sendConnFd(l, connFd) {
		syscall.Close(int(connFd))
		netConn.Close()
		syscall.Close(fds[1])
		return -1
	}

	pendingTestConn.mu.Lock()
	pendingTestConn.fd = connFd
	pendingTestConn.held = true
	pendingTestConn.mu.Unlock()

	*peerOut = C.int(fds[1])
	*idOut = C.ulonglong(c.id)
	return 0
}

// TsnetTestReuseConnNumber closes the C end of the last test
// connection and gives the free number to a second connection.
//
// The step mirrors the fault of the upstream table. The sender closes
// the number after the send, and a later connection takes it. The two
// connections then carry the same number.
//
// The kernel gives the lowest free number. The function therefore
// holds every lower number while it makes the second connection. It
// gives the C end of that connection to the caller, and the caller
// closes it.
//
// It returns 0 on success, EBADF without a pending connection, and -1
// when the second connection took another number.
//
//export TsnetTestReuseConnNumber
func TsnetTestReuseConnNumber(fdOut *C.int) C.int {
	pendingTestConn.mu.Lock()
	number := pendingTestConn.fd
	held := pendingTestConn.held
	pendingTestConn.held = false
	pendingTestConn.mu.Unlock()
	if !held {
		return C.EBADF
	}

	// The probe below duplicates this socket. The anchor opens before
	// the close, so it cannot take the number of the connection.
	anchor, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1
	}
	defer syscall.Close(anchor)

	// The sender closes its end, exactly as the accept loop does.
	syscall.Close(int(number))

	var spare []int
	defer func() {
		for _, fd := range spare {
			syscall.Close(fd)
		}
	}()
	for i := 0; i < testReuseTries; i++ {
		got, err := dupCloseOnExec(anchor)
		if err != nil {
			return -1
		}
		if C.int(got) != number {
			spare = append(spare, got)
			continue
		}
		// The number is free again, and it is the lowest free number.
		syscall.Close(got)
		_, conn := net.Pipe()
		var connFd C.int
		if _, err := newTrackedConn(conn, &connFd); err != nil {
			conn.Close()
			return -1
		}
		if connFd != number {
			// Another thread took the number between the two calls.
			syscall.Close(int(connFd))
			return -1
		}
		*fdOut = connFd
		return 0
	}
	return -1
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
