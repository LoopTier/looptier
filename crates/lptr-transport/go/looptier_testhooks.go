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

// connMarks counts the marks of each connection record of the
// overlay.
//
// The key of both maps is the id of the connection record. A test
// reads the counts of one connection, so a connection of another
// path cannot move those values.
var connMarks struct {
	mu sync.Mutex
	// cleanups counts the cleanup of one record.
	cleanups map[uint64]int
	// copyExits counts the copy goroutines of one record that
	// finished every step.
	copyExits map[uint64]int
}

// noteConnCleanup counts one cleanup of the connection id.
func noteConnCleanup(id uint64) {
	connMarks.mu.Lock()
	defer connMarks.mu.Unlock()
	if connMarks.cleanups == nil {
		connMarks.cleanups = map[uint64]int{}
	}
	connMarks.cleanups[id]++
}

// noteCopyExit counts one copy goroutine of the connection id that
// reached its end.
func noteCopyExit(id uint64) {
	connMarks.mu.Lock()
	defer connMarks.mu.Unlock()
	if connMarks.copyExits == nil {
		connMarks.copyExits = map[uint64]int{}
	}
	connMarks.copyExits[id]++
}

// TsnetTestConnCleanups reports the cleanup count of one connection.
//
// The cleanup closes the Go end of the socket pair and the connection
// of the tailnet. It must run one time for one connection. The count
// is the only evidence of that rule from the other side of the FFI.
//
//export TsnetTestConnCleanups
func TsnetTestConnCleanups(id C.ulonglong) C.int {
	connMarks.mu.Lock()
	defer connMarks.mu.Unlock()
	return C.int(connMarks.cleanups[uint64(id)])
}

// TsnetTestConnCopyExits reports the count of copy goroutines of one
// connection that reached their end.
//
// One connection carries two copy goroutines. A close on either side
// must end both of them, so the count must reach two. A goroutine
// that parks on a read of a closed end leaves the count below that
// value. No other mark of the overlay names such a goroutine.
//
//export TsnetTestConnCopyExits
func TsnetTestConnCopyExits(id C.ulonglong) C.int {
	connMarks.mu.Lock()
	defer connMarks.mu.Unlock()
	return C.int(connMarks.copyExits[uint64(id)])
}

// TsnetTrackedConnCount reports the count of connection records of
// the overlay.
//
// A record enters the table in newTrackedConn, and it leaves the
// table in the cleanup of that record. A count above the value from
// before a closed connection names a connection without an owner.
//
//export TsnetTrackedConnCount
func TsnetTrackedConnCount() C.int {
	trackedConns.mu.Lock()
	defer trackedConns.mu.Unlock()
	return C.int(len(trackedConns.m))
}

// lastForwarded holds the record and the descriptor number of the
// last connection that forwardOne gave to the host program.
//
// The forwarding step closes its own copy of that number after the
// send, so the number is free after the step. A test of a reused
// number gives the number to a second connection.
var lastForwarded struct {
	mu sync.Mutex
	// id is the record of the connection.
	id uint64
	// fd is the number that the step forwarded.
	fd C.int
	// set reports that one forwarding step ran.
	set bool
}

// noteForwardedConn keeps the record and the descriptor number of one
// forwarded connection.
func noteForwardedConn(id uint64, fd C.int) {
	lastForwarded.mu.Lock()
	defer lastForwarded.mu.Unlock()
	lastForwarded.id = id
	lastForwarded.fd = fd
	lastForwarded.set = true
}

// clearForwardedConn takes the mark of the last forwarded connection
// away.
//
// A test export clears the mark before its own forwarding step. The
// answer of lastForwardedConn then names that step alone, and no
// earlier connection of the process.
func clearForwardedConn() {
	lastForwarded.mu.Lock()
	defer lastForwarded.mu.Unlock()
	lastForwarded.set = false
}

// lastForwardedConn reports the record and the descriptor number of
// the last forwarded connection.
//
// It reports false while no forwarding step ran after the last clear.
func lastForwardedConn() (uint64, C.int, bool) {
	lastForwarded.mu.Lock()
	defer lastForwarded.mu.Unlock()
	return lastForwarded.id, lastForwarded.fd, lastForwarded.set
}

// connCleanupHold holds the cleanup of one connection record.
//
// The cleanup of a record must find its own record, even after a
// second connection took the descriptor number of the first one. The
// close of that number and the start of the cleanup are one event, so
// a test cannot reach the window between them with a timer. The hold
// puts the cleanup at that exact point instead.
type connCleanupHold struct {
	// id names the record whose cleanup the hold waits for.
	id uint64
	// reached closes when the cleanup of that record enters the hold.
	reached chan struct{}
	// release closes when the test lets the cleanup go on.
	release chan struct{}
	// once keeps the close of release to one call.
	once sync.Once
}

// connCleanupHoldBound is the longest time that the hold keeps one
// cleanup.
//
// A test that fails between the arm and the release leaves the
// cleanup in the hold. The bound gives that goroutine its thread
// back, so the test binary ends.
const connCleanupHoldBound = 30 * time.Second

// connCleanupHoldState holds the armed hold of the process.
var connCleanupHoldState struct {
	mu sync.Mutex
	// hold is the hold of the last arm, or nil.
	hold *connCleanupHold
	// armed reports that the hold still waits for a cleanup.
	armed bool
}

// holdConnCleanup holds the cleanup of the record id until the test
// releases it.
//
// The cleanup goes on at once while no test armed the hold for this
// record. The first cleanup of that record takes the arm away, so a
// test that fails after the arm holds no later cleanup.
func holdConnCleanup(id uint64) {
	connCleanupHoldState.mu.Lock()
	h := connCleanupHoldState.hold
	if !connCleanupHoldState.armed || h == nil || h.id != id {
		connCleanupHoldState.mu.Unlock()
		return
	}
	connCleanupHoldState.armed = false
	connCleanupHoldState.mu.Unlock()

	close(h.reached)
	select {
	case <-h.release:
	case <-time.After(connCleanupHoldBound):
	}
}

// TsnetConnCleanupHoldArm holds the next cleanup of the record id.
//
//export TsnetConnCleanupHoldArm
func TsnetConnCleanupHoldArm(id C.ulonglong) C.int {
	connCleanupHoldState.mu.Lock()
	defer connCleanupHoldState.mu.Unlock()
	connCleanupHoldState.hold = &connCleanupHold{
		id:      uint64(id),
		reached: make(chan struct{}),
		release: make(chan struct{}),
	}
	connCleanupHoldState.armed = true
	return 0
}

// TsnetConnCleanupHoldWait waits until the cleanup enters the hold.
//
// It returns 1 when the cleanup arrived inside boundMs milliseconds,
// and 0 when it did not.
//
//export TsnetConnCleanupHoldWait
func TsnetConnCleanupHoldWait(boundMs C.int) C.int {
	connCleanupHoldState.mu.Lock()
	h := connCleanupHoldState.hold
	connCleanupHoldState.mu.Unlock()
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

// TsnetConnCleanupHoldRelease lets the held cleanup go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TsnetConnCleanupHoldRelease
func TsnetConnCleanupHoldRelease() C.int {
	connCleanupHoldState.mu.Lock()
	h := connCleanupHoldState.hold
	connCleanupHoldState.hold = nil
	connCleanupHoldState.armed = false
	connCleanupHoldState.mu.Unlock()
	if h == nil {
		return C.EBADF
	}
	h.once.Do(func() { close(h.release) })
	return 0
}

// testReuseTries bounds the search for the free descriptor number.
const testReuseTries = 64

// newTestConnPair makes one socket pair that stands for a connection
// of the tailnet.
//
// The near end becomes the net.Conn of a record of the overlay. The
// far end goes to the caller: a read of that end reports the close of
// the connection, and a write of it reaches the copy goroutine.
func newTestConnPair() (net.Conn, C.int, error) {
	fds, err := syscall.Socketpair(syscall.AF_LOCAL, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, -1, err
	}
	// FileConn duplicates the descriptor, so the file closes here.
	file := os.NewFile(uintptr(fds[0]), "looptier-test-conn")
	netConn, err := net.FileConn(file)
	file.Close()
	if err != nil {
		syscall.Close(fds[1])
		return nil, -1, err
	}
	return netConn, C.int(fds[1]), nil
}

// holdNumber holds every free number below number, so the next socket
// of the process takes number itself.
//
// The kernel gives the lowest free number to a new socket. The
// function therefore duplicates one anchor socket until the duplicate
// lands on number. It closes that duplicate, and it gives the lower
// duplicates back to the caller. The caller closes them after its own
// socket call.
//
// The number must be free at the call. It is free, and it is the
// lowest free number, when the function reports true.
func holdNumber(number C.int) ([]int, bool) {
	anchor, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	if C.int(anchor) == number {
		// The anchor took the number itself. Its duplicate takes
		// another number, and the close then frees the number again.
		dup, dupErr := dupCloseOnExec(anchor)
		syscall.Close(anchor)
		if dupErr != nil {
			return nil, false
		}
		anchor = dup
	}
	defer syscall.Close(anchor)

	var spare []int
	for i := 0; i < testReuseTries; i++ {
		got, err := dupCloseOnExec(anchor)
		if err != nil {
			return spare, false
		}
		if C.int(got) == number {
			syscall.Close(got)
			return spare, true
		}
		spare = append(spare, got)
	}
	return spare, false
}

// closeAll closes every descriptor of fds.
func closeAll(fds []int) {
	for _, fd := range fds {
		syscall.Close(fd)
	}
}

// TsnetTestTrackedConn builds one connection of the accept path and
// forwards it through the listener ld.
//
// The function calls forwardOne, the forwarding step of the accept
// loop. That step builds the record of the connection, sends the C
// end of its socket pair, and closes its own copy of that number. A
// change of the step therefore reaches every test of this export.
//
// A socket pair stands for the connection of the tailnet. The
// function gives the far end of that pair to the caller. A read of
// that end reports the close of the connection, and a write of it
// reaches the copy goroutine. The caller closes it.
//
// The function writes the id of the connection record into idOut. The
// caller reads the marks of that id.
//
// It returns 0 on success, EBADF for an unknown listener, and -1 for
// a failed pair or a failed forward.
//
//export TsnetTestTrackedConn
func TsnetTestTrackedConn(ld C.int, peerOut *C.int, idOut *C.ulonglong) C.int {
	trackedListeners.mu.Lock()
	l := trackedListeners.m[ld]
	trackedListeners.mu.Unlock()
	if l == nil {
		return C.EBADF
	}
	netConn, peer, err := newTestConnPair()
	if err != nil {
		return -1
	}
	clearForwardedConn()
	if err := forwardOne(l, netConn); err != nil {
		syscall.Close(int(peer))
		return -1
	}
	id, _, ok := lastForwardedConn()
	if !ok {
		syscall.Close(int(peer))
		return -1
	}
	*peerOut = peer
	*idOut = C.ulonglong(id)
	return 0
}

// TsnetTestReuseConnNumber gives the number of the last forwarded
// connection to a second forwarded connection.
//
// The forwarding step closes its own copy of the number after the
// send, so a later socket pair can take that number. This function
// mirrors that order: it holds every lower number, so the socket pair
// of the second connection takes the number of the first one. The two
// connections then carry the same number, and the record of the first
// one must stay its own.
//
// The function writes the far end of the second connection into
// peerOut, and its record id into idOut. The caller closes the far
// end.
//
// It returns 0 on success, EBADF for an unknown listener or without a
// forwarded connection, and -1 for a failed step. It also returns -1
// when the second connection took another number: the test then fails
// on the number, and it reports the state of the process.
//
//export TsnetTestReuseConnNumber
func TsnetTestReuseConnNumber(ld C.int, peerOut *C.int, idOut *C.ulonglong) C.int {
	trackedListeners.mu.Lock()
	l := trackedListeners.m[ld]
	trackedListeners.mu.Unlock()
	if l == nil {
		return C.EBADF
	}
	_, number, ok := lastForwardedConn()
	if !ok {
		return C.EBADF
	}
	// The pair of the second connection opens first. Its own
	// descriptors would otherwise take the free number.
	netConn, peer, err := newTestConnPair()
	if err != nil {
		return -1
	}
	spare, held := holdNumber(number)
	defer closeAll(spare)
	if !held {
		netConn.Close()
		syscall.Close(int(peer))
		return -1
	}
	clearForwardedConn()
	if err := forwardOne(l, netConn); err != nil {
		syscall.Close(int(peer))
		return -1
	}
	id, got, ok := lastForwardedConn()
	if !ok || got != number {
		// Another thread took the number between the two calls.
		syscall.Close(int(peer))
		return -1
	}
	*peerOut = peer
	*idOut = C.ulonglong(id)
	return 0
}

// TsnetTestDialConn builds one connection of the dial path.
//
// The function calls trackDialedConn, the connection step of
// TsnetDialTimeout. A socket pair stands for the connection of the
// tailnet, so the call needs no control server and no tailnet. A
// change of the step therefore reaches every test of this export.
//
// The C end of the connection goes to the caller, exactly as it goes
// to the host program after a dial. The caller owns that number. The
// far end of the stand-in pair goes to the caller as well.
//
// It returns 0 on success and -1 for a failed pair or a failed step.
//
//export TsnetTestDialConn
func TsnetTestDialConn(peerOut *C.int, connOut *C.int, idOut *C.ulonglong) C.int {
	netConn, peer, err := newTestConnPair()
	if err != nil {
		return -1
	}
	var connFd C.int
	id, err := trackDialedConn(netConn, &connFd)
	if err != nil {
		syscall.Close(int(peer))
		return -1
	}
	*peerOut = peer
	*connOut = connFd
	*idOut = C.ulonglong(id)
	return 0
}

// TsnetTestReuseDialConn gives the number of one dialed connection to
// a second dialed connection.
//
// The host program owns the number of a dialed connection, and it
// closes that number at the end of the connection. A second dial can
// then take the free number. The upstream record carries that number
// as its key, so the second record hides the first one.
//
// The caller gives the number away with the call: the function closes
// it. The function then holds every lower number, so the socket pair
// of the second connection takes the number itself.
//
// The caller owns the C end and the far end of the second connection,
// and it closes both.
//
// It returns 0 on success and -1 for a failed pair or a failed step.
// It also returns -1 when the second connection took another number:
// the test then fails on the number, and it reports the state of the
// process.
//
//export TsnetTestReuseDialConn
func TsnetTestReuseDialConn(number C.int, peerOut *C.int, connOut *C.int, idOut *C.ulonglong) C.int {
	// The pair of the second connection opens first. Its own
	// descriptors would otherwise take the free number.
	netConn, peer, err := newTestConnPair()
	if err != nil {
		return -1
	}
	// The caller holds the number until this point, so no other
	// socket of the process can take it before the search below.
	syscall.Close(int(number))
	spare, held := holdNumber(number)
	defer closeAll(spare)
	if !held {
		netConn.Close()
		syscall.Close(int(peer))
		return -1
	}
	var connFd C.int
	id, err := trackDialedConn(netConn, &connFd)
	if err != nil {
		syscall.Close(int(peer))
		return -1
	}
	if connFd != number {
		// Another thread took the number between the two calls.
		syscall.Close(int(connFd))
		syscall.Close(int(peer))
		return -1
	}
	*peerOut = peer
	*connOut = connFd
	*idOut = C.ulonglong(id)
	return 0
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
