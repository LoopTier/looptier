// SPDX-License-Identifier: Apache-2.0
//
// Parts of this file follow tailscale.go of libtailscale.
// Copyright (c) Tailscale Inc & AUTHORS. License: BSD-3-Clause.
// The file THIRD-PARTY.md holds the license text.

// An overlay file for the libtailscale c-archive.
//
// The file holds the node lifecycle of an embedded node: a join that
// the host program can give up, and a close that always runs.
//
// The upstream TsnetUp marks the server as started on success only,
// and the upstream TsnetClose does nothing for a server that carries
// no start mark. A join that fails, or a join that the host program
// gives up at its deadline, therefore leaves the netstack, the log
// uploader, the log ring files, and the log route of a live server
// behind. The upstream close also holds a note that it cannot cancel
// the up call.
//
// The submodule points at the upstream commit, so this package adds
// these functions here instead. The file declares package main, the
// package of the submodule, so it uses the server table of the
// upstream file.
//
// The submodule also exports tailscale_close. That function takes a
// node out of the server table without this lifecycle. It leaves out
// the cancel of the up call, the log file, and the phase rule. The
// Rust crate binds no tailscale_close for that reason. Every close of
// a node must go through TsnetCloseAlways.
package main

//#include "errno.h"
import "C"

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// nodePhase names the lifecycle position of one embedded node.
//
// The close of a tsnet server must not run before or with the start of
// that server. The upstream states the rule at its Close function
// (tsnet.go:434: "It must not be called before or concurrently with
// Start"), and that close reads the subsystem table that the start
// fills (tsnet.go:648: s.sys = sys). The phase therefore decides what
// TsnetCloseAlways may do.
//
// The set holds no closed phase. A close takes the record out of the
// record table, and that removal retires the record.
type nodePhase int

const (
	// phaseCreated: the record exists, and the start of the server did
	// not run. A close skips the server: the subsystem table is empty.
	phaseCreated nodePhase = iota
	// phaseStarting: the start of the server runs now. A close must
	// wait, so TsnetUpTracked performs it after the start.
	phaseStarting
	// phaseStarted: the start of the server returned without an error.
	// A close closes the server.
	phaseStarted
)

// errNodeAbandoned names a join that the host program gave up before
// the wait for the tailnet started.
var errNodeAbandoned = errors.New("the host program closed the node before the tailnet wait")

// dialDrainBound is the longest wait for the dials of one node.
//
// The close of a node cancels the dial context of that node first. A
// dial in flight then leaves the tsnet server. The close waits for
// that exit, so no dial stands inside Server.Close.
//
// The bound covers a dial that does not answer the cancel. The close
// of the node then leaves its wait. A node that never closes would
// hold the shutdown of the whole service.
//
// The close of the server still waits for that dial. The last dial of
// the node starts that close on a goroutine of its own. The call of
// the host program therefore stays bounded, and no dial stands inside
// Server.Close.
const dialDrainBound = 2 * time.Second

// serverCloses counts the calls of Server.Close that this overlay
// made and that returned.
//
// The host program reads the count with TsnetServerCloseCount. A close
// of a started node must raise it by one. The count is the only
// evidence of that call from the other side of the FFI: the node
// table, the cancel, and the log file all change without it.
var serverCloses atomic.Int64

// trackedNode holds the overlay state of one embedded node.
type trackedNode struct {
	// route is the log route of the host program, or nil. It owns the
	// write end of the pipe.
	route *logRoute
	// cancel ends the context of the up call in flight, or nil.
	cancel context.CancelFunc
	// phase is the lifecycle position of the node. A close reads it
	// under the record lock and then retires the record.
	phase nodePhase
	// closeRequested holds the close of a node that the host program
	// gave up while the start of the server ran. TsnetUpTracked reads
	// the flag after the start and performs the close itself.
	closeRequested bool
	// dialCtx is the context of every dial of this node. The close of
	// the node cancels it, so each dial in flight leaves the server.
	dialCtx context.Context
	// dialCancel ends dialCtx.
	dialCancel context.CancelFunc
	// dials counts the dials of this node in flight. A dial raises
	// the count at the gate and lowers it at its return.
	dials int
	// closing marks a close that began. The gate then admits no dial.
	closing bool
	// drained closes when the last dial of a closing node returned.
	drained chan struct{}
	// drainedClosed keeps the close of drained to one call.
	drainedClosed bool
	// pendingClose holds the tsnet server of a close that waits for
	// the last dial of the node, or nil. closeNode writes it when the
	// drain bound passed, and endDial closes that server.
	pendingClose *server
}

// beginClosing marks the record as closing and ends every dial of the
// node. The caller holds the record lock.
//
// The cancel reaches each dial in flight. The dial leaves the tsnet
// server, and it lowers the dial count. The last such dial closes the
// drained channel. A record without a dial closes that channel here.
func (t *trackedNode) beginClosing() {
	t.closing = true
	if t.dialCancel != nil {
		t.dialCancel()
	}
	if t.dials == 0 {
		t.closeDrained()
	}
}

// closeDrained closes the drained channel one time. The caller holds
// the record lock.
func (t *trackedNode) closeDrained() {
	if t.drained != nil && !t.drainedClosed {
		t.drainedClosed = true
		close(t.drained)
	}
}

// trackedNodes holds one record for each node with overlay state.
//
// A function that needs both this lock and the server lock takes this
// one first. Every other path takes one of the two locks alone, so
// that order holds for the whole package.
var trackedNodes struct {
	mu sync.Mutex
	m  map[C.int]*trackedNode
}

// trackedLocked returns the record of sd and makes one when it is
// absent. The caller holds the record lock.
func trackedLocked(sd C.int) *trackedNode {
	if trackedNodes.m == nil {
		trackedNodes.m = map[C.int]*trackedNode{}
	}
	t := trackedNodes.m[sd]
	if t == nil {
		ctx, cancel := context.WithCancel(context.Background())
		t = &trackedNode{
			dialCtx:    ctx,
			dialCancel: cancel,
			drained:    make(chan struct{}),
		}
		trackedNodes.m[sd] = t
	}
	return t
}

// beginDial admits one dial of the node of sd.
//
// The gate holds two rules. The dial needs the started phase. The
// upstream Server.Dial calls Server.Start (tsnet.go:214). The upstream
// forbids a start before or with the close (tsnet.go:434).
//
// The dial also needs a record that no close marked. A late endpoint
// of such a dial would escape the stack close of the node. gVisor
// states the rule at stack.go:1903: "Endpoints created or modified
// during this call may not get closed".
//
// The function raises the dial count of the record under the record
// lock. The close of the node then waits for that dial. The caller
// calls endDial at every exit of the dial.
//
// It returns the record, the dial context of the node, and true on
// success. It returns nil, nil, and false for a node that the gate
// refuses.
func beginDial(sd C.int) (*trackedNode, context.Context, bool) {
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	t := trackedNodes.m[sd]
	if t == nil || t.closing || t.phase != phaseStarted {
		return nil, nil, false
	}
	t.dials++
	return t, t.dialCtx, true
}

// endDial reports the return of one dial of the record t.
//
// The last dial of a closing node closes the drained channel. The
// close of that node then leaves its wait.
//
// That last dial also takes a pending close of the server. closeNode
// leaves such a close behind when the drain bound passed. The dial
// count is zero at this point, and the gate admits no new dial. The
// stack close of the node therefore reaches every endpoint.
//
// The close of the server runs one time: the record gives the server
// away under the lock. It runs on its own goroutine, because the close
// of a live server takes time. The thread of this dial belongs to the
// host program, so that dial returns at once.
//
// The test build counts each transfer of a pending close. The count
// rises before the goroutine starts, so it stands when this dial
// reports its result. A test then reads the transfer without a timer.
func endDial(t *trackedNode) {
	trackedNodes.mu.Lock()
	t.dials--
	var pending *server
	if t.closing && t.dials == 0 {
		t.closeDrained()
		pending = t.pendingClose
		t.pendingClose = nil
	}
	trackedNodes.mu.Unlock()
	if pending != nil {
		notePendingCloseTransfer()
		go finishDeferredClose(t, pending)
	}
}

// finishDeferredClose closes the server s of the record t and ends the
// log route of that node.
//
// closeNode left both steps behind: the drain bound passed with a dial
// in flight. The last dial of the node reached endDial, and this
// function runs on its own goroutine from that call.
//
// The close of the server writes its last lines through the log route
// of the node. The log file therefore closes after that call. The
// reader of the host program can then read the whole teardown. The
// close of the file makes the end of file available to that reader.
// Nothing here joins the reader.
//
// The call of the host program returned long before this point, so no
// caller reads the error of the close. A failed close goes to the node
// log instead, through the log route of that node.
//
// The test build holds this goroutine at two points. It can also turn
// the result of the close into a failure. A test then reads the order
// of the two steps and the failure line of the node log.
func finishDeferredClose(t *trackedNode, s *server) {
	// The test build holds the goroutine here, before the close of the
	// server. A test then reads the report of the last dial while this
	// close stands.
	holdDeferredClose()
	err := deferredCloseResult(closeServer(s))
	if err != nil && s.s.Logf != nil {
		s.s.Logf("looptier: the close of the node after its last dial failed: %v", err)
	}
	// The test build holds the goroutine here, between the close of the
	// server and the close of the log file. A test then reads the last
	// lines of the teardown while the log route stands open.
	holdDeferredLogClose()
	if t.route != nil {
		t.route.close()
		noteLogFileClosed()
	}
}

// waitForDials waits for the dials of the record t to return.
//
// beginClosing cancelled the dial context of the node before this
// call. Each dial in flight therefore leaves the tsnet server by
// itself. The wait carries dialDrainBound, so a dial that ignores the
// cancel holds the close for that time only.
//
// It returns true when every dial of the node returned. It returns
// false when the bound passed with a dial in flight. The caller must
// not close the server on the second answer.
func waitForDials(t *trackedNode) bool {
	trackedNodes.mu.Lock()
	done := t.drained
	trackedNodes.mu.Unlock()
	if done == nil {
		return true
	}
	select {
	case <-done:
		return true
	case <-time.After(dialDrainBound):
		return false
	}
}

// deferServerClose gives the close of the server s to the last dial of
// the record t.
//
// The caller reached the drain bound with a dial in flight. A close of
// the server would then stand beside that dial. An endpoint of such a
// call can escape the stack close. gVisor states the rule at
// stack.go:1903: "Endpoints created or modified during this call may
// not get closed". The close of the server therefore waits.
//
// The function reads the dial count under the record lock. A count of
// zero names a dial that returned between the bound and this call. The
// function then reports false, and the caller closes the server
// itself. endDial gives that close away in every other case.
//
// It returns true when the last dial of the node takes the close. The
// test build counts that answer.
func deferServerClose(t *trackedNode, s *server) bool {
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	if t.dials == 0 {
		return false
	}
	t.pendingClose = s
	noteDeferredServerClose()
	return true
}

// closeServer closes the tsnet server of s and counts the call.
//
// The close frees the netstack, the WireGuard engine, the magic
// socket, and the local API listener of the node.
//
// The counter rises after the call returned. The test build also marks
// the entry of the call. A test then tells a close in flight from a
// close that never ran.
//
// It returns the error of the close.
func closeServer(s *server) error {
	noteServerCloseStart()
	err := s.s.Close()
	serverCloses.Add(1)
	return err
}

// serverPresent reports whether the server table still holds sd.
func serverPresent(sd C.int) bool {
	servers.mu.Lock()
	defer servers.mu.Unlock()
	return servers.m[sd] != nil
}

// installLogFile gives the node of sd a log route and keeps the file
// for the close of the node.
//
// The function holds both table locks for the whole install, in the
// documented order: the record table first, the server table second. A
// close of the node therefore stands either before the install or
// after it. It cannot take the server between the test of the server
// table and the write of the record, so no log file stays without an
// owner.
//
// The install belongs to the setup of the node. It therefore runs in
// the created phase alone. A later install would write the logger
// fields of the server. The start of that server reads the same
// fields, and a live node writes its log through them. The function
// therefore reads the phase under the record lock. It stops before
// open when the node left that phase.
//
// open builds the log route, and route installs the loggers of the
// server. The function calls open only when the phase allows the
// install and the server table still holds sd. The descriptor of a
// closed node therefore never becomes a file. A nil result of open
// means "no file": route then installs the discard logger.
//
// The function closes the log route of an earlier call. A second call on
// one node thus leaves one file only. That close can wait for its reader.
// It therefore runs after the release of both locks.
//
// It returns 0 on success, EBUSY for a node that left the created
// phase, and EBADF for an unknown server.
func installLogFile(sd C.int, open func() *logRoute, route func(*server, *logRoute)) C.int {
	var earlier *logRoute
	// The deferred calls run in the reverse order. This close is thus the
	// last one, and it holds no lock.
	defer func() { earlier.close() }()
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	if t := trackedNodes.m[sd]; t != nil && t.phase != phaseCreated {
		return C.EBUSY
	}
	servers.mu.Lock()
	defer servers.mu.Unlock()
	s := servers.m[sd]
	if s == nil {
		return C.EBADF
	}
	r := open()
	route(s, r)
	t := trackedLocked(sd)
	earlier = t.route
	t.route = r
	return 0
}

// beginStart marks the node of sd as starting.
//
// It returns false when a close already took the node out of the
// server table, and false when the host program gave the node up. The
// caller then closes what is left and leaves the start out.
func beginStart(sd C.int) bool {
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	if !serverPresent(sd) {
		return false
	}
	t := trackedLocked(sd)
	if t.closeRequested {
		return false
	}
	t.phase = phaseStarting
	return true
}

// finishStart records the result of the start of the node of sd, and
// keeps the cancel function of the up call in flight.
//
// The phase and the cancel function enter the record under one lock,
// so a close after this point always finds both.
//
// It returns false when the host program gave the node up while the
// start ran. The caller then performs the close that TsnetCloseAlways
// could not perform.
func finishStart(sd C.int, started bool, cancel context.CancelFunc) bool {
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	t := trackedLocked(sd)
	if started {
		t.phase = phaseStarted
		t.cancel = cancel
	} else {
		t.phase = phaseCreated
	}
	return !t.closeRequested
}

// takeNodeForClose removes the node of sd from both tables for a
// close.
//
// The function marks the record as closing first. The dial gate then
// admits no dial of this node. Each dial in flight takes the cancel
// of the dial context. The mark stands on both branches below. A node
// in the starting phase keeps its record. A dial after that start must
// therefore find the mark as well.
//
// A node in the starting phase stays in both tables: the upstream
// forbids a close before or with the start of the server. The function
// records the close in that case, and it reports the close as pending.
// TsnetUpTracked performs the close after the start.
//
// The function returns the phase that it read under the lock. The
// record leaves the record table, so the phase field of that record
// tells the caller nothing after the return. closeNode takes the
// returned value instead.
//
// The caller then holds the two values alone, so it reads the record
// fields without the lock. The dial count of that record still needs
// the lock: a dial in flight lowers it from another goroutine.
func takeNodeForClose(sd C.int) (s *server, t *trackedNode, phase nodePhase, pending bool) {
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	t = trackedNodes.m[sd]
	if t != nil {
		phase = t.phase
		t.beginClosing()
		if phase == phaseStarting {
			t.closeRequested = true
			return nil, nil, phase, true
		}
		delete(trackedNodes.m, sd)
	}
	servers.mu.Lock()
	defer servers.mu.Unlock()
	s = servers.m[sd]
	if s != nil {
		delete(servers.m, sd)
	}
	return s, t, phase, false
}

// closeNode closes one embedded node and its overlay state.
//
// The order is: cancel the up call, close the server, close the log
// file. The cancel lets a blocked up call return, so the calling
// thread of the host program ends. The close of the log file gives the
// reader of the host program the end of file.
//
// The function closes the server only when phase says that the start
// of the server returned without an error. A close of a server that
// never started reads an empty subsystem table. The phase comes from
// takeNodeForClose, which read it under the record lock.
//
// The function waits for the dials of the node before it closes the
// server. beginClosing cancelled the dial context, so each dial in
// flight leaves the server by itself. The wait carries dialDrainBound.
//
// A dial that stands past that bound takes the close of the server.
// The function gives the server to the record of the node, and the
// last endDial of that record closes it. The call of the host program
// therefore stays bounded. No dial stands inside Server.Close on
// either path, so the stack close reaches every endpoint of the node.
//
// The cancel of the up call runs here on both paths. The two tables
// gave the node up in takeNodeForClose already.
//
// The log file of the node closes here on the immediate path alone.
// On the deferred path the goroutine that closes the server owns the
// file. It closes the file after that close returned. The last lines
// of the teardown therefore reach the log route of the node.
//
// Nothing synchronizes that goroutine with this call. The goroutine
// can end before this call returns, and it can end after it.
//
// The log reader of the host program ends when it reads the end of
// file. The close of the log file makes that end available. No caller
// joins the reader. The exit of the process waits for neither the
// reader nor the goroutine.
//
// The function counts a close of the server that returned. The host
// program reads the count with TsnetServerCloseCount.
//
// Known upstream gap: a start that fails after the netstack creation
// leaves the netstack open (tsnet.go:679-885). The error pool of the
// start closes the log buffer, the network monitor, the dialer, and
// the local API listener, but it never registers netstack.Close. This
// overlay must not close the server on that path: the rest of the
// subsystem table is already closed. The gap belongs to the upstream
// package, and this file does not try to fix it.
//
// Known gap of this overlay: a dial can ignore the cancel of its
// context. The close of the server then waits for the life of the
// process. The last dial of the node takes that close, and that dial
// never comes. The tsnet server stays open with it. The log file of
// the node stays open as well, because the goroutine of the deferred
// close never runs. The log reader thread of the host program
// therefore never reads its end of file. All three stay for the life
// of the process. The design takes safety over cleanup here. A close
// of the server beside such a dial can leave an endpoint open. gVisor
// states that rule for the netstack (stack.go:1903). The call of the
// host program still stays bounded. The drain bound ends the wait of
// this function. The close of the log route waits routeCloseBound at
// most for its reader. The close deadline of the daemon bounds the
// whole FFI call.
//
// It returns 0 on success and -1 when the close of the server failed.
// A close that the last dial of the node takes returns 0. The close of
// the server did not run at that point.
func closeNode(s *server, t *trackedNode, phase nodePhase) C.int {
	if t == nil {
		return 0
	}
	rc := C.int(0)
	if t.cancel != nil {
		t.cancel()
	}
	deferred := false
	if s != nil && phase == phaseStarted {
		if !waitForDials(t) {
			// The test build holds the close here, between the drain
			// bound and the recheck of the dial count below.
			holdDrainRecheck()
			// A dial stands past the drain bound. The last dial of the
			// node closes the server instead.
			deferred = deferServerClose(t, s)
		}
		if !deferred && closeServer(s) != nil {
			rc = -1
		}
	}
	if !deferred && t.route != nil {
		// The deferred close writes its own lines into the log file.
		// The goroutine of that close therefore closes the file.
		t.route.close()
		noteLogFileClosed()
	}
	return rc
}

// TsnetUpTracked starts the server of sd and waits for the tailnet.
//
// The function starts the server first. The start is idempotent: the
// up call of the vendored server starts it again through the local
// client, and the second start returns the result of the first one.
// The explicit start gives the overlay the start mark before the wait,
// so TsnetCloseAlways knows that a close is safe.
//
// The wait runs on a context that TsnetCloseAlways cancels. The
// watcher of the up call then returns the context error, so the
// calling thread leaves the call. The vendored up call takes the
// background context, which never ends.
//
// A close that arrives while the start runs cannot close the node: the
// upstream forbids a close before or with the start. TsnetCloseAlways
// records that close instead, and this function performs it right
// after the start. The function then reports an error and never calls
// the up call.
//
// It returns 0 on success, EBADF for an unknown server, ECANCELED for
// a join that the host program gave up, and -1 for another error. A
// caller reads the detail of a failure with tsnet_errmsg. The
// ECANCELED code covers every join that the host program gave up,
// whatever the start of the node did. The node of such a join is
// closed or closing. The code tells that join from a join that the
// node itself ended.
//
//export TsnetUpTracked
func TsnetUpTracked(sd C.int) C.int {
	rc := upTracked(sd)
	noteUpCode(rc)
	return rc
}

// upTracked holds the body of TsnetUpTracked.
//
// The exported function keeps the return code for the observer of the
// test build. That observer is the only reader of the code inside
// this process.
func upTracked(sd C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	if !beginStart(sd) {
		// The host program gave the node up before the start. The
		// close of TsnetCloseAlways did nothing, so it runs here.
		return closeAbandoned(sd, s)
	}
	// The test build holds the node in the starting phase here.
	holdStart()

	startErr := s.s.Start()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if !finishStart(sd, startErr == nil, cancel) {
		// The host program gave the node up while the start ran. The
		// close waited for this point, so it runs here.
		if startErr == nil {
			s.started = true
			return closeAbandoned(sd, s)
		}
		// The start failed as well. The close of the host program
		// still decides the code. The node is closed, and the host
		// program asked for that close. The record of the start error
		// stays on the node object for a debugger.
		s.recErr(startErr)
		left, record, phase, _ := takeNodeForClose(sd)
		endPeerWatches(sd)
		closeNode(left, record, phase)
		return C.ECANCELED
	}
	if startErr != nil {
		return s.recErr(startErr)
	}
	s.started = true

	_, err := s.s.Up(ctx)
	if err != nil && ctx.Err() != nil {
		// TsnetCloseAlways cancelled the wait, so the node is closed
		// or closing. The wait ended for that close, not for a failure
		// of the node.
		s.recErr(errNodeAbandoned)
		return C.ECANCELED
	}
	return s.recErr(err)
}

// closeAbandoned closes what is left of the node of sd and reports the
// abandoned join.
//
// The close takes the server out of the server table. From that point
// tsnet_errmsg gives EBADF for sd, so no caller reads the text of the
// abandon. The return code is the contract. The host program tells
// ECANCELED from the error of a join that the node itself ended. The
// record on the node object stays for a debugger only.
func closeAbandoned(sd C.int, s *server) C.int {
	s.recErr(errNodeAbandoned)
	left, record, phase, _ := takeNodeForClose(sd)
	endPeerWatches(sd)
	closeNode(left, record, phase)
	return C.ECANCELED
}

// TsnetCloseAlways closes the node of sd whatever the up call does.
//
// The function takes the server out of the server table first, so a
// later tailscale_close finds no server and returns EBADF. The server
// therefore closes one time only.
//
// A node in the starting phase is the one exception. The upstream
// forbids a close before or with the start of the server, so the
// function records the close and returns 0. It closes nothing, and it
// leaves both tables as they are. TsnetUpTracked performs that close
// right after the start, and it leaves the up call out.
//
// It returns 0 on success, EBADF for an unknown node, and -1 when the
// close of the server failed.
//
//export TsnetCloseAlways
func TsnetCloseAlways(sd C.int) C.int {
	s, t, phase, pending := takeNodeForClose(sd)
	if pending {
		return 0
	}
	if s == nil && t == nil {
		return C.EBADF
	}
	// The bus watch of a peer subscription holds the local API server
	// of the node. The tsnet close waits for that server, so the
	// watches end first.
	endPeerWatches(sd)
	return closeNode(s, t, phase)
}

// TsnetTrackedCount reports the count of embedded nodes in the server
// table of the package.
//
// One node enters the table at tailscale_new and leaves it at its
// close. A count above the value from before a failed setup names a
// node without an owner. The host program asserts the value in its
// tests.
//
//export TsnetTrackedCount
func TsnetTrackedCount() C.int {
	servers.mu.Lock()
	defer servers.mu.Unlock()
	return C.int(len(servers.m))
}

// TsnetServerCloseCount reports the count of tsnet server closes that
// this overlay made.
//
// The count rises by one for each call of Server.Close that returned.
// A close of a node that never started makes no such call, so it
// leaves the count as it is.
//
// The close of the server is invisible from the host program: the
// node table, the cancel of the up call, and the close of the log file
// all happen without it. The host program therefore asserts this count
// in its tests.
//
//export TsnetServerCloseCount
func TsnetServerCloseCount() C.int {
	return C.int(serverCloses.Load())
}
