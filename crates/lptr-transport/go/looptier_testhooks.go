//go:build looptier_testhooks

// SPDX-License-Identifier: Apache-2.0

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
	"errors"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
	"tailscale.com/version"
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

// heldCall is one call of the overlay that a hold keeps.
//
// The id names the record that the call works on. A zero id matches
// every call of the hold point.
type heldCall struct {
	// id is the record of the call, or zero for every call.
	id uint64
	// reached closes when a call enters the hold.
	reached chan struct{}
	// release closes when the test lets the call go on.
	release chan struct{}
	// once keeps the close of release to one call.
	once sync.Once
}

// testHoldBound is the longest time that a hold keeps one call.
//
// A test that fails between the arm and the release leaves the call
// in the hold. The bound gives that call its thread back, so the test
// binary ends.
const testHoldBound = 30 * time.Second

// testHold holds calls of the overlay at one point of the code.
//
// A hold point stands inside a window that no timer can reach. The
// accept window, the dial window, the forward window, the cleanup
// entry, and the drain recheck are such points. A test arms the hold,
// waits for the call, acts, and then releases the call.
//
// One arm holds one call. A test that needs two calls in the window at
// one time arms the hold two times. Each release then lets one call go
// on, in the order of arrival.
//
// The mutex covers both fields. A blocking wait never holds it.
type testHold struct {
	mu sync.Mutex
	// arms holds the calls that the hold still waits for, in the order
	// of the arm calls.
	arms []*heldCall
	// held holds the calls inside the hold, in the order of arrival.
	held []*heldCall
}

// arm holds the next call of the hold point.
//
// An id of zero matches every call. Another value matches the call of
// that record alone. A second arm holds a second call.
func (h *testHold) arm(id uint64) C.int {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.arms = append(h.arms, &heldCall{
		id:      id,
		reached: make(chan struct{}),
		release: make(chan struct{}),
	})
	return 0
}

// takeArmLocked takes the first arm of the hold that matches the
// record id. The caller holds the mutex.
//
// It returns nil when no arm matches.
func (h *testHold) takeArmLocked(id uint64) *heldCall {
	for i, c := range h.arms {
		if c.id == 0 || c.id == id {
			h.arms = append(h.arms[:i], h.arms[i+1:]...)
			return c
		}
	}
	return nil
}

// enter holds the call of the record id until the test releases it.
//
// The call goes on at once while no arm of the hold matches it. The
// call takes its arm away. A test that fails after the arm therefore
// holds one later call at most.
func (h *testHold) enter(id uint64) {
	h.mu.Lock()
	c := h.takeArmLocked(id)
	if c == nil {
		h.mu.Unlock()
		return
	}
	h.held = append(h.held, c)
	h.mu.Unlock()

	close(c.reached)
	select {
	case <-c.release:
	case <-time.After(testHoldBound):
	}
}

// wait waits until every armed call entered the hold.
//
// It returns 1 when the calls arrived inside boundMs milliseconds. It
// returns 0 when the bound passed first. It also returns 0 when the
// hold waits for no call and holds none.
func (h *testHold) wait(boundMs C.int) C.int {
	h.mu.Lock()
	waiting := append([]*heldCall(nil), h.arms...)
	inside := len(h.held)
	h.mu.Unlock()
	if len(waiting) == 0 {
		if inside == 0 {
			return 0
		}
		return 1
	}
	bound := time.After(time.Duration(boundMs) * time.Millisecond)
	for _, c := range waiting {
		select {
		case <-c.reached:
		case <-bound:
			return 0
		}
	}
	return 1
}

// release lets one held call go on.
//
// The oldest call of the hold goes first. The function takes an arm
// away instead while the hold keeps no call. The call of that arm then
// never waits.
//
// It returns 0 on success. It returns EBADF when the hold holds no
// call and waits for none.
func (h *testHold) release() C.int {
	h.mu.Lock()
	var c *heldCall
	switch {
	case len(h.held) > 0:
		c, h.held = h.held[0], h.held[1:]
	case len(h.arms) > 0:
		c, h.arms = h.arms[0], h.arms[1:]
	}
	h.mu.Unlock()
	if c == nil {
		return C.EBADF
	}
	c.once.Do(func() { close(c.release) })
	return 0
}

// acceptHold holds one accept call inside the window between the
// duplicate of the receive end and the receive call.
//
// The upstream accept path leaves that window open on the descriptor
// number of the host program. A test of the window needs the accept
// call at that exact point.
var acceptHold testHold

// holdAccept holds one accept call until the test releases it.
func holdAccept() {
	acceptHold.enter(0)
}

// TsnetAcceptHoldArm holds the next accept call in the window.
//
//export TsnetAcceptHoldArm
func TsnetAcceptHoldArm() C.int {
	return acceptHold.arm(0)
}

// TsnetAcceptHoldWait waits until an accept call enters the hold.
//
// It returns 1 when the call arrived inside boundMs milliseconds, and
// 0 when it did not.
//
//export TsnetAcceptHoldWait
func TsnetAcceptHoldWait(boundMs C.int) C.int {
	return acceptHold.wait(boundMs)
}

// TsnetAcceptHoldRelease lets the held accept call go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TsnetAcceptHoldRelease
func TsnetAcceptHoldRelease() C.int {
	return acceptHold.release()
}

// dialHold holds one dial inside the window of its lifecycle gate.
//
// The window stands between the gate and the call of Server.Dial. A
// test of the gate closes the node while a dial stands there.
var dialHold testHold

// holdDial holds one dial until the test releases it.
func holdDial() {
	dialHold.enter(0)
}

// TsnetDialHoldArm holds the next dial inside its gate.
//
//export TsnetDialHoldArm
func TsnetDialHoldArm() C.int {
	return dialHold.arm(0)
}

// TsnetDialHoldWait waits until a dial enters the hold.
//
// It returns 1 when the dial arrived inside boundMs milliseconds, and
// 0 when it did not.
//
//export TsnetDialHoldWait
func TsnetDialHoldWait(boundMs C.int) C.int {
	return dialHold.wait(boundMs)
}

// TsnetDialHoldRelease lets the held dial go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TsnetDialHoldRelease
func TsnetDialHoldRelease() C.int {
	return dialHold.release()
}

// drainRecheckHold holds one node close between the drain bound and
// the recheck of the dial count.
//
// closeNode reaches that point when a dial stands past the drain
// bound. A dial can return inside that window. The close then finds a
// dial count of zero, and it closes the server itself. No timer of a
// test can reach that window, so the hold puts the close at the exact
// point.
var drainRecheckHold testHold

// holdDrainRecheck holds one node close until the test releases it.
func holdDrainRecheck() {
	drainRecheckHold.enter(0)
}

// TsnetDrainRecheckHoldArm holds the next node close at the recheck.
//
//export TsnetDrainRecheckHoldArm
func TsnetDrainRecheckHoldArm() C.int {
	return drainRecheckHold.arm(0)
}

// TsnetDrainRecheckHoldWait waits until a close enters the hold.
//
// It returns 1 when the close arrived inside boundMs milliseconds, and
// 0 when it did not.
//
//export TsnetDrainRecheckHoldWait
func TsnetDrainRecheckHoldWait(boundMs C.int) C.int {
	return drainRecheckHold.wait(boundMs)
}

// TsnetDrainRecheckHoldRelease lets the held close go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TsnetDrainRecheckHoldRelease
func TsnetDrainRecheckHoldRelease() C.int {
	return drainRecheckHold.release()
}

// deferredCloseHold holds the deferred close of one node before the
// close of its server.
//
// endDial starts that close on a goroutine of its own. The dial itself
// returns at once. No timer of a test can prove that order, so the
// hold keeps the goroutine at its first step. The dial must report its
// result while the hold stands.
var deferredCloseHold testHold

// holdDeferredClose holds one deferred close until the test releases
// it.
func holdDeferredClose() {
	deferredCloseHold.enter(0)
}

// TsnetDeferredCloseHoldArm holds the next deferred close of a node.
//
//export TsnetDeferredCloseHoldArm
func TsnetDeferredCloseHoldArm() C.int {
	return deferredCloseHold.arm(0)
}

// TsnetDeferredCloseHoldWait waits until a deferred close enters the
// hold.
//
// It returns 1 when the close arrived inside boundMs milliseconds, and
// 0 when it did not.
//
//export TsnetDeferredCloseHoldWait
func TsnetDeferredCloseHoldWait(boundMs C.int) C.int {
	return deferredCloseHold.wait(boundMs)
}

// TsnetDeferredCloseHoldRelease lets the held deferred close go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TsnetDeferredCloseHoldRelease
func TsnetDeferredCloseHoldRelease() C.int {
	return deferredCloseHold.release()
}

// deferredLogCloseHold holds the deferred close of one node. The hold
// stands between the close of its server and the close of its log
// file.
//
// The close of the server writes its last lines through the log route
// of the node. The log file must therefore close after that call. The
// window between the two steps is short, so no timer of a test can
// reach it. The hold puts the goroutine at that exact point.
var deferredLogCloseHold testHold

// holdDeferredLogClose holds one deferred close before its log file
// close until the test releases it.
func holdDeferredLogClose() {
	deferredLogCloseHold.enter(0)
}

// TsnetDeferredLogCloseHoldArm holds the next deferred close before
// its log file close.
//
//export TsnetDeferredLogCloseHoldArm
func TsnetDeferredLogCloseHoldArm() C.int {
	return deferredLogCloseHold.arm(0)
}

// TsnetDeferredLogCloseHoldWait waits until a deferred close enters
// the hold.
//
// It returns 1 when the close arrived inside boundMs milliseconds, and
// 0 when it did not.
//
//export TsnetDeferredLogCloseHoldWait
func TsnetDeferredLogCloseHoldWait(boundMs C.int) C.int {
	return deferredLogCloseHold.wait(boundMs)
}

// TsnetDeferredLogCloseHoldRelease lets the held deferred close go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TsnetDeferredLogCloseHoldRelease
func TsnetDeferredLogCloseHoldRelease() C.int {
	return deferredLogCloseHold.release()
}

// errTestDeferredClose is the failure that a test puts on one deferred
// close of a server.
var errTestDeferredClose = errors.New("the test hook failed the deferred close of the node")

// failNextDeferredClose holds the request of a test for one failed
// deferred close.
var failNextDeferredClose atomic.Bool

// deferredCloseResult reports the result of one deferred close of a
// server.
//
// It gives the result of the call back. It gives the failure of the
// test hook instead when a test asked for one. The request covers one
// close, so the next close reports its own result again.
//
// A real close of a live server rarely fails. The failure line of
// finishDeferredClose therefore needs this hook. The production build
// holds the other form of this function, which returns err.
func deferredCloseResult(err error) error {
	if failNextDeferredClose.Swap(false) {
		return errTestDeferredClose
	}
	return err
}

// TsnetFailNextDeferredClose makes the next deferred close report a
// failure.
//
// The close of the server itself still runs. The hook changes the
// reported result alone, so the node log carries the failure line.
//
//export TsnetFailNextDeferredClose
func TsnetFailNextDeferredClose() C.int {
	failNextDeferredClose.Store(true)
	return 0
}

// pendingCloseTransfers counts the pending server closes that a last
// dial took from the record of its node.
var pendingCloseTransfers atomic.Int64

// notePendingCloseTransfer counts one pending close that a dial took.
//
// endDial calls it before it starts the goroutine of that close. The
// count therefore stands when the dial reports its result.
func notePendingCloseTransfer() {
	pendingCloseTransfers.Add(1)
}

// TsnetPendingCloseTransfers reports the count of pending server
// closes that a last dial took.
//
// TsnetDeferredServerCloses counts the closes that a node gave away.
// This count names the dial that took one. The two counts differ while
// a dial still stands in the gate of its node.
//
// The count rises before the goroutine of the close starts. A test
// reads it right after the report of a dial, so it needs no timer.
//
//export TsnetPendingCloseTransfers
func TsnetPendingCloseTransfers() C.int {
	return C.int(pendingCloseTransfers.Load())
}

// deferredServerCloses counts the server closes that the overlay gave
// to the last dial of a node.
var deferredServerCloses atomic.Int64

// noteDeferredServerClose counts one server close that the overlay
// gave away.
//
// deferServerClose calls it under the record lock, for each close that
// the last dial of a node takes.
func noteDeferredServerClose() {
	deferredServerCloses.Add(1)
}

// TsnetDeferredServerCloses reports the count of server closes that
// the overlay gave to the last dial of a node.
//
// The close of a node can give that close away. It gives it away when
// the drain bound passed with a dial in flight. A dial can still
// return inside the window of the recheck. The close then runs in the
// call of the host program, and this count stands.
//
// The record of the node leaves the record table with the close, so no
// observer can read its pending close. A test reads this count
// instead.
//
//export TsnetDeferredServerCloses
func TsnetDeferredServerCloses() C.int {
	return C.int(deferredServerCloses.Load())
}

// serverCloseStarts counts the calls of Server.Close of the overlay
// that began.
var serverCloseStarts atomic.Int64

// noteServerCloseStart marks the entry of one call of Server.Close.
//
// closeServer calls it before the close itself. The mark therefore
// stands for a close in flight as well.
func noteServerCloseStart() {
	serverCloseStarts.Add(1)
}

// TsnetServerCloseStarts reports the count of tsnet server closes that
// began.
//
// TsnetServerCloseCount counts the calls that returned. A call in
// flight leaves that count as it is. This count rises before the call.
//
// A test of the drain path reads both counts. The close of the server
// must not begin while a dial of that node stands in its gate.
//
//export TsnetServerCloseStarts
func TsnetServerCloseStarts() C.int {
	return C.int(serverCloseStarts.Load())
}

// forwardHold holds one forwarding step between the record of a
// connection and the send of its descriptor.
//
// A test of a failed send retires the listener at that point. The
// send then finds the closed flag of the record.
var forwardHold testHold

// holdForward holds one forwarding step until the test releases it.
func holdForward() {
	forwardHold.enter(0)
}

// TsnetForwardHoldArm holds the next forwarding step before its send.
//
//export TsnetForwardHoldArm
func TsnetForwardHoldArm() C.int {
	return forwardHold.arm(0)
}

// TsnetForwardHoldWait waits until a forwarding step enters the hold.
//
// It returns 1 when the step arrived inside boundMs milliseconds, and
// 0 when it did not.
//
//export TsnetForwardHoldWait
func TsnetForwardHoldWait(boundMs C.int) C.int {
	return forwardHold.wait(boundMs)
}

// TsnetForwardHoldRelease lets the held forwarding step go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TsnetForwardHoldRelease
func TsnetForwardHoldRelease() C.int {
	return forwardHold.release()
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
// descriptor to the host program. The copy of this side stays open
// until the accept reads the record, or until the retirement. The
// caller therefore gives the descriptor away with the call.
//
// The message carries the record id 0. No record holds that id, so
// the accept of the descriptor names no peer address.
//
// It returns 0 on success, EBADF for an unknown listener, and -1 for
// a failed send.
//
//export TsnetSendTestConn
func TsnetSendTestConn(ld C.int, fd C.int) C.int {
	trackedListeners.mu.Lock()
	l := trackedListeners.m[ld]
	trackedListeners.mu.Unlock()
	if l == nil {
		syscall.Close(int(fd))
		return C.EBADF
	}
	// The send owns the descriptor from here on.
	if err := sendConnFd(l, fd, 0); err != nil {
		return -1
	}
	return 0
}

// TsnetSendShortTestConn sends one descriptor with a part of a
// record.
//
// The function stands beside TsnetSendTestConn. The difference is the
// size of the frame: this form sends one byte less than a record. The
// accept of that message therefore meets a short record, the state
// that a split stream transfer leaves.
//
// The caller gives the descriptor away with the call.
//
// It returns 0 when the short frame reached the socket. It returns
// EBADF for an unknown or retired listener, and -1 for a failed send.
//
//export TsnetSendShortTestConn
func TsnetSendShortTestConn(ld C.int, fd C.int) C.int {
	defer syscall.Close(int(fd))
	trackedListeners.mu.Lock()
	l := trackedListeners.m[ld]
	if l == nil || l.closed {
		trackedListeners.mu.Unlock()
		return C.EBADF
	}
	dup, err := dupCloseOnExec(l.sendFd)
	trackedListeners.mu.Unlock()
	if err != nil {
		return -1
	}
	defer syscall.Close(dup)

	short := make([]byte, connIDBytes-1)
	rights := syscall.UnixRights(int(fd))
	if _, err := syscall.SendmsgN(dup, short, rights, nil, 0); err != nil {
		return -1
	}
	return 0
}

// TsnetSendRightsTestConn sends one whole record with count
// descriptors.
//
// The function stands beside TsnetSendTestConn. The frame holds the
// full size of a record. The control part carries the count
// descriptors of fds. A count of zero sends the frame without a
// control part. A record of the accept path carries one descriptor,
// so any other count makes a message of another shape.
//
// The caller gives every descriptor away with the call.
//
// It returns 0 when the whole frame reached the socket. It returns
// EBADF for an unknown or retired listener, EINVAL for a bad count,
// and -1 for a failed send.
//
//export TsnetSendRightsTestConn
func TsnetSendRightsTestConn(ld C.int, fds *C.int, count C.int) C.int {
	if count < 0 || (count > 0 && fds == nil) {
		return C.EINVAL
	}
	var given []int
	for _, fd := range unsafe.Slice(fds, int(count)) {
		given = append(given, int(fd))
	}
	defer closeAll(given)

	trackedListeners.mu.Lock()
	l := trackedListeners.m[ld]
	if l == nil || l.closed {
		trackedListeners.mu.Unlock()
		return C.EBADF
	}
	dup, err := dupCloseOnExec(l.sendFd)
	trackedListeners.mu.Unlock()
	if err != nil {
		return -1
	}
	defer syscall.Close(dup)

	var wire [connIDBytes]byte
	var rights []byte
	if len(given) > 0 {
		rights = syscall.UnixRights(given...)
	}
	if err := sendFrame(dup, wire[:], rights); err != nil {
		return -1
	}
	return 0
}

// probeListener stands for the network listener of a probe record.
//
// A probe record carries no tailnet listener. This listener counts its
// close calls instead. No accept loop runs on a probe record, so the
// accept call of this listener only waits for the close.
type probeListener struct {
	// closes counts the close calls.
	closes atomic.Int32
	// done closes at the first close call.
	done chan struct{}
	// once keeps the close of done to one call.
	once sync.Once
}

// Accept waits for the close of the listener.
func (p *probeListener) Accept() (net.Conn, error) {
	<-p.done
	return nil, net.ErrClosed
}

// Close counts one close call.
func (p *probeListener) Close() error {
	p.closes.Add(1)
	p.once.Do(func() { close(p.done) })
	return nil
}

// Addr gives an empty address. No caller of a probe record reads it.
func (p *probeListener) Addr() net.Addr {
	return &net.TCPAddr{}
}

// socketIdentity names one socket by its device and its inode.
//
// A descriptor number can name another socket after a close. The
// identity names the socket itself, so a reused number shows a
// different identity.
type socketIdentity struct {
	dev uint64
	ino uint64
}

// identityOf reads the identity of the socket of fd.
//
// It returns false when fd names no open descriptor.
func identityOf(fd int) (socketIdentity, bool) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return socketIdentity{}, false
	}
	return socketIdentity{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true
}

// stillNames reports whether fd still names the socket of id.
func stillNames(fd int, id socketIdentity) bool {
	got, ok := identityOf(fd)
	return ok && got == id
}

// listenerProbe holds the parts of the last probe record.
//
// The retirement sets the descriptor fields of a record to -1. The
// probe keeps the numbers and the identities from before, so a test
// can check each part after the retirement.
var listenerProbe struct {
	mu sync.Mutex
	// set reports that a probe record exists.
	set bool
	// recvFd is the number of the Go copy of the receive end.
	recvFd int
	// recvID is the identity of the socket of recvFd.
	recvID socketIdentity
	// sendFd is the number of the send end.
	sendFd int
	// sendID is the identity of the socket of sendFd.
	sendID socketIdentity
	// ln is the network listener of the record.
	ln *probeListener
}

// The bits of the answer of TsnetListenProbeOpenParts.
const (
	// probeRecvOpen marks a Go copy of the receive end that still
	// names its socket.
	probeRecvOpen = 1 << 0
	// probeSendOpen marks a send end that still names its socket.
	probeSendOpen = 1 << 1
	// probeListenerOpen marks a network listener without a close.
	probeListenerOpen = 1 << 2
)

// TsnetListenProbeRecord builds one listener record for a probe of its
// retirement.
//
// The record is the record of TsnetListenTestRecord with a network
// listener of the probe. The function keeps the numbers and the
// identities of the two descriptors of the Go side. A later call of
// TsnetListenProbeOpenParts checks each part of the record.
//
// It returns 0 on success and -1 for a failed step.
//
//export TsnetListenProbeRecord
func TsnetListenProbeRecord(listenerOut *C.int) C.int {
	s := &server{s: &tsnet.Server{}}
	ln := &probeListener{done: make(chan struct{})}
	l, rc := newTrackedListener(s, ln, listenerOut)
	if rc != 0 {
		return rc
	}
	trackedListeners.mu.Lock()
	recvFd, sendFd := l.recvFd, l.sendFd
	trackedListeners.mu.Unlock()
	recvID, recvOK := identityOf(recvFd)
	sendID, sendOK := identityOf(sendFd)
	if !recvOK || !sendOK {
		retireListener(*listenerOut, l)
		syscall.Close(int(*listenerOut))
		return -1
	}

	listenerProbe.mu.Lock()
	defer listenerProbe.mu.Unlock()
	listenerProbe.set = true
	listenerProbe.recvFd = recvFd
	listenerProbe.recvID = recvID
	listenerProbe.sendFd = sendFd
	listenerProbe.sendID = sendID
	listenerProbe.ln = ln
	return 0
}

// TsnetListenProbeOpenParts reports the parts of the probe record that
// stay open.
//
// A number that names no descriptor is closed. A number that names
// another socket is closed as well: a later descriptor took the free
// number. The network listener is open while it took no close call.
//
// The answer holds one bit for each open part. Bit 1 names the Go copy
// of the receive end. Bit 2 names the send end. Bit 4 names the
// network listener. The answer is 0 when every part closed, and -1
// when no probe record exists.
//
//export TsnetListenProbeOpenParts
func TsnetListenProbeOpenParts() C.int {
	listenerProbe.mu.Lock()
	defer listenerProbe.mu.Unlock()
	if !listenerProbe.set {
		return -1
	}
	var open C.int
	if stillNames(listenerProbe.recvFd, listenerProbe.recvID) {
		open |= probeRecvOpen
	}
	if stillNames(listenerProbe.sendFd, listenerProbe.sendID) {
		open |= probeSendOpen
	}
	if listenerProbe.ln.closes.Load() == 0 {
		open |= probeListenerOpen
	}
	return open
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

// TsnetTestConnCleanupTotal reports the cleanup count of every
// connection record of the process.
//
// A live test of the accept path or the dial path holds no record id.
// The production entry points give the host program a descriptor
// alone. Such a test reads the total instead, against a value from
// before its own connections.
//
//export TsnetTestConnCleanupTotal
func TsnetTestConnCleanupTotal() C.int {
	connMarks.mu.Lock()
	defer connMarks.mu.Unlock()
	total := 0
	for _, n := range connMarks.cleanups {
		total += n
	}
	return C.int(total)
}

// TsnetTestConnCopyExitTotal reports the count of copy goroutines of
// the process that reached their end.
//
// One connection carries two copy goroutines. A live test reads this
// total the same way as TsnetTestConnCleanupTotal.
//
//export TsnetTestConnCopyExitTotal
func TsnetTestConnCopyExitTotal() C.int {
	connMarks.mu.Lock()
	defer connMarks.mu.Unlock()
	total := 0
	for _, n := range connMarks.copyExits {
		total += n
	}
	return C.int(total)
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
// The accept call closes the copy of that number after it reads the
// record. The number is therefore free after the accept. A test of a
// reused number gives the number to a second connection.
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
// The cleanup of a record must find its own record. That rule holds
// after a second connection took the descriptor number of the first
// one. The close of that number and the start of the cleanup are one
// event. A
// test cannot reach the window between them with a timer. The hold
// puts the cleanup at that exact point instead.
var connCleanupHold testHold

// holdConnCleanup holds the cleanup of the record id until the test
// releases it.
func holdConnCleanup(id uint64) {
	connCleanupHold.enter(id)
}

// TsnetConnCleanupHoldArm holds the next cleanup of the record id.
//
// An id of zero holds the next cleanup of any record.
//
//export TsnetConnCleanupHoldArm
func TsnetConnCleanupHoldArm(id C.ulonglong) C.int {
	return connCleanupHold.arm(uint64(id))
}

// TsnetConnCleanupHoldWait waits until the cleanup enters the hold.
//
// It returns 1 when the cleanup arrived inside boundMs milliseconds,
// and 0 when it did not.
//
//export TsnetConnCleanupHoldWait
func TsnetConnCleanupHoldWait(boundMs C.int) C.int {
	return connCleanupHold.wait(boundMs)
}

// TsnetConnCleanupHoldRelease lets the held cleanup go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TsnetConnCleanupHoldRelease
func TsnetConnCleanupHoldRelease() C.int {
	return connCleanupHold.release()
}

// testReuseTries bounds the search for the free descriptor number.
//
// A live node holds many descriptors. The free number of a connection
// can then stand far above the lowest free number. The search walks
// one number at a time, so the bound must carry that distance.
const testReuseTries = 4096

// newTestConnPair makes one socket pair that stands for a connection
// of the tailnet.
//
// The near end becomes the net.Conn of a record of the overlay. The
// far end goes to the caller: a read of that end reports the close of
// the connection, and a write of it reaches the copy goroutine.
func newTestConnPair() (net.Conn, C.int, error) {
	// The pair carries the close-on-exec flag, as a connection of the
	// tailnet does. A child process of a test then holds no end of it.
	fds, err := socketpair()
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

// socketCloseOnExec makes one socket and marks it close-on-exec.
//
// The flag SOCK_CLOEXEC belongs to Linux. The Go syscall package
// declares no such name on macOS. The portable form therefore makes
// the socket without a flag, and then sets the flag with fcntl. The
// two steps stand under the read side of syscall.ForkLock. A fork of
// another goroutine then cannot run between them, and no child
// process inherits the descriptor. The Go standard library uses the
// same form in net.sysSocket.
//
// It returns the descriptor on success, and -1 with the error of the
// socket call on failure.
func socketCloseOnExec(domain, typ, proto int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := syscall.Socket(domain, typ, proto)
	if err != nil {
		return -1, err
	}
	syscall.CloseOnExec(fd)
	return fd, nil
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
// The duplicate of a descriptor takes the lowest free number, so the
// search walks upwards. A duplicate above the target number therefore
// names an occupied target, and the search stops there.
//
// The number must be free at the call. It is free, and it is the
// lowest free number, when the function reports held. It reports taken
// when another descriptor holds the number. Neither value means a
// failed step.
func holdNumber(number C.int) (spare []int, held, taken bool) {
	anchor, err := socketCloseOnExec(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, false, false
	}
	if C.int(anchor) == number {
		// The anchor took the number itself. Its duplicate takes
		// another number, and the close then frees the number again.
		dup, dupErr := dupCloseOnExec(anchor)
		syscall.Close(anchor)
		if dupErr != nil {
			return nil, false, false
		}
		anchor = dup
	}
	defer syscall.Close(anchor)

	for i := 0; i < testReuseTries; i++ {
		got, err := dupCloseOnExec(anchor)
		if err != nil {
			return spare, false, false
		}
		if C.int(got) == number {
			syscall.Close(got)
			return spare, true, false
		}
		spare = append(spare, got)
		if C.int(got) > number {
			// Another descriptor holds the target number.
			return spare, false, true
		}
	}
	return spare, false, false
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
// loop. That step builds the record of the connection first. It then
// sends the C end of its socket pair. The copy of that number stays
// open until the accept reads the record. A change of the step
// therefore reaches every test of this export.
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
// The accept call closes the copy of the number after it reads the
// record. A later socket pair can then take that number. The caller
// therefore accepts the first connection before this call. The
// function holds every lower number. The socket pair of the second
// connection then takes the number of the first one. The two
// connections then carry the same number. The record of the first one
// must stay its own.
//
// The function writes the far end of the second connection into
// peerOut, and its record id into idOut. The caller closes the far
// end.
//
// It returns 0 on success and -1 for a failed step. It returns EBADF
// for an unknown listener, and for a listener without a forwarded
// connection. It returns EAGAIN when another descriptor holds the
// number, before or after the forward. That code alone means a taken
// number: a test may try again on it, and on no other code. The
// forwarded connection of a late EAGAIN waits in the queue of the
// listener.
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
	spare, held, taken := holdNumber(number)
	defer closeAll(spare)
	if !held {
		netConn.Close()
		syscall.Close(int(peer))
		if taken {
			return C.EAGAIN
		}
		return -1
	}
	clearForwardedConn()
	if err := forwardOne(l, netConn); err != nil {
		syscall.Close(int(peer))
		return -1
	}
	id, got, ok := lastForwardedConn()
	if !ok {
		syscall.Close(int(peer))
		return -1
	}
	if got != number {
		// Another thread took the number between the two calls.
		syscall.Close(int(peer))
		return C.EAGAIN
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
// The C end of the connection goes to the caller. It goes there
// exactly as it goes to the host program after a dial. The caller
// owns that number. The far end of the stand-in pair goes to the
// caller as well.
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
// The host program owns the number of a dialed connection. It closes
// that number at the end of the connection. A second dial can then
// take the free number. The upstream record carries that number as its
// key, so the second record hides the first one.
//
// The caller gives the number away with the call: the function closes
// it. The function then holds every lower number, so the socket pair
// of the second connection takes the number itself.
//
// The caller owns the C end and the far end of the second connection,
// and it closes both.
//
// It returns 0 on success and -1 for a failed pair or a failed step.
// It also returns -1 when the second connection took another number.
// The test then fails on the number, and it reports the state of the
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
	// The caller holds the number until this point. No other socket
	// of the process can therefore take it before the search below.
	syscall.Close(int(number))
	spare, held, _ := holdNumber(number)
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

// droppedLogLines counts the lines that the log bridge dropped.
var droppedLogLines atomic.Int64

// noteDroppedLogLine counts one line that held a secret.
func noteDroppedLogLine() {
	droppedLogLines.Add(1)
}

// TsnetTestDroppedLogLines reports the count of log lines that the
// bridge dropped because they held a secret.
//
// A test of the filter reads the count. A count of zero shows that no
// line of the test held a secret, so the test proves nothing.
//
//export TsnetTestDroppedLogLines
func TsnetTestDroppedLogLines() C.int {
	return C.int(droppedLogLines.Load())
}

// routeDroppedLines counts the lines that a full log route dropped.
var routeDroppedLines atomic.Int64

// noteRouteDroppedLine counts one line that a full route dropped.
func noteRouteDroppedLine() {
	routeDroppedLines.Add(1)
}

// TsnetTestRouteDroppedLines reports the count of log lines that the
// routes dropped because a pipe and its queue were full.
//
// A test of a reader that reads nothing reads the count. A count of
// zero shows that the route never filled, so the test proves nothing.
//
//export TsnetTestRouteDroppedLines
func TsnetTestRouteDroppedLines() C.int {
	return C.int(routeDroppedLines.Load())
}

// TsnetTestScrubLine reports whether the scrub of the log bridge drops
// one line.
//
// The scrub list is invisible from the other side of the FFI. A test
// of the list gives one line here. The call writes nothing, and it
// counts no dropped line.
//
// It returns 1 when the line holds a secret of the list, and 0 when
// the bridge keeps the line. It returns -1 for a null text.
//
//export TsnetTestScrubLine
func TsnetTestScrubLine(text *C.char) C.int {
	if text == nil {
		return -1
	}
	if holdsLogSecret(C.GoString(text)) {
		return 1
	}
	return 0
}

// TsnetTestLogLine writes one line through the log route of a node.
//
// text holds n bytes. They can hold a NUL byte. The line goes to the
// file descriptor fd through the same logger as the log of a node.
// The caller keeps the descriptor.
//
// It returns 0 on success, and EBADF for a descriptor below zero.
//
//export TsnetTestLogLine
func TsnetTestLogLine(fd C.int, text *C.char, n C.int) C.int {
	if fd < 0 || n < 0 {
		return C.EBADF
	}
	dup, err := dupCloseOnExec(int(fd))
	if err != nil {
		return C.EBADF
	}
	r := newLogRoute(C.int(dup))
	defer r.close()
	r.nodeLogf("%s", C.GoBytes(unsafe.Pointer(text), n))
	return 0
}

// TsnetTestLogDrops closes a log route that dropped n lines and wrote no
// line after them.
//
// A real route reaches this state only when a drop and the last write
// run at one time. The call makes that state on a copy of fd, so the
// test needs no race. It returns 0 on success, and EBADF for a bad
// descriptor.
//
//export TsnetTestLogDrops
func TsnetTestLogDrops(fd C.int, n C.int) C.int {
	dup, err := dupCloseOnExec(int(fd))
	if err != nil {
		return C.EBADF
	}
	r := newLogRoute(C.int(dup))
	r.dropped.Store(int64(n))
	r.close()
	return 0
}

// TsnetTestNodeLogLine writes one line through the logger of the node
// sd.
//
// TsnetSetLogFDTracked installs the log route of a node as its logger.
// This call writes through that installed logger. A test therefore
// sees the real route of a node, not a copy of its writer. text holds
// n bytes, and they can hold a NUL byte.
//
// It returns 0 on success, and EBADF for an unknown node. It returns
// -1 for a null text or a count below zero.
//
//export TsnetTestNodeLogLine
func TsnetTestNodeLogLine(sd C.int, text *C.char, n C.int) C.int {
	if text == nil || n < 0 {
		return -1
	}
	servers.mu.Lock()
	s := servers.m[sd]
	var logf func(string, ...any)
	if s != nil {
		logf = s.s.Logf
	}
	servers.mu.Unlock()
	if logf == nil {
		return C.EBADF
	}
	logf("%s", C.GoBytes(unsafe.Pointer(text), n))
	return 0
}

// logFileCloses counts the log files that the overlay closed.
var logFileCloses atomic.Int64

// noteLogFileClosed counts one closed log file of the overlay.
//
// The two close sites of a node call it: closeNode on the immediate
// path, and finishDeferredClose on the deferred path.
func noteLogFileClosed() {
	logFileCloses.Add(1)
}

// TsnetLogFileCloses reports the count of node log files that the
// overlay closed.
//
// The count covers the two close sites of a node. closeNode closes
// the file on the immediate path. finishDeferredClose closes it on
// the deferred path. A second log route install of one node closes an
// earlier file, and that close stays out of the count. The install
// belongs to the setup of the node, not to its close.
//
// The close of the log file gives the reader of the host program its
// end of file. One node must close its file one time only. On the
// deferred path that close must also come after the close of the
// server. The close of the server writes its last lines through the
// same route.
//
// The file itself is invisible from the other side of the FFI, so a
// test reads this count.
//
//export TsnetLogFileCloses
func TsnetLogFileCloses() C.int {
	return C.int(logFileCloses.Load())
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

// TsnetTestVersion writes the long and the short version of the node.
//
// The values come from the package tailscale.com/version. Each one is
// the link-time stamp of the build script, if the link set it. The
// long text goes into longOut, a buffer of longLen bytes. The short
// text goes into shortOut, a buffer of shortLen bytes. Each text ends
// with a NUL byte. unstableOut gets 1 when the node calls its build
// unstable, else 0. The health warning of an unstable build reads the
// same value.
//
// It returns 0, or ERANGE when a buffer is too short for its text.
//
// The long stamp holds the text of the short stamp. The version file
// of the module holds it too. A byte search of the archive therefore
// cannot find the short stamp. A test reads both values here.
//
//export TsnetTestVersion
func TsnetTestVersion(longOut *C.char, longLen C.int, shortOut *C.char, shortLen C.int, unstableOut *C.int) C.int {
	for _, out := range []struct {
		buf  *C.char
		n    C.int
		text string
	}{
		{longOut, longLen, version.Long()},
		{shortOut, shortLen, version.Short()},
	} {
		if out.buf == nil || out.n <= 0 || len(out.text) >= int(out.n) {
			return C.ERANGE
		}
		buf := unsafe.Slice((*byte)(unsafe.Pointer(out.buf)), int(out.n))
		copy(buf, out.text)
		buf[len(out.text)] = 0
	}
	if unstableOut != nil {
		*unstableOut = 0
		if version.IsUnstableBuild() {
			*unstableOut = 1
		}
	}
	return 0
}

// TsnetTestPeerRekey gives one peer a new node key in a peer set.
//
// The set of a peer watch takes a node, and then the same node ID with
// a new node key. That is the input of a peer that logged in again.
// The set must then hold the new key only.
//
// It returns the count of keys of the set, or -1 when the set lacks
// the new key.
//
//export TsnetTestPeerRekey
func TsnetTestPeerRekey() C.int {
	set := newPeerSet()
	first := &tailcfg.Node{ID: 7, Key: key.NewNode().Public()}
	second := &tailcfg.Node{ID: 7, Key: key.NewNode().Public()}
	set.change(first)
	set.change(second)
	if _, ok := set.byKey[second.Key.String()]; !ok {
		return -1
	}
	return C.int(len(set.byKey))
}
