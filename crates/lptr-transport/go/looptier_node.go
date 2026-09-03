// SPDX-License-Identifier: MIT OR Apache-2.0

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
package main

//#include "errno.h"
import "C"

import (
	"context"
	"errors"
	"os"
	"sync"
)

// nodePhase names the lifecycle position of one embedded node.
//
// The close of a tsnet server must not run before or with the start of
// that server. The upstream states the rule at its Close function
// (tsnet.go:434: "It must not be called before or concurrently with
// Start"), and that close reads the subsystem table that the start
// fills (tsnet.go:648: s.sys = sys). The phase therefore decides what
// TsnetCloseAlways may do.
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
	// phaseClosed: the close of the node ran, and the record left the
	// record table.
	phaseClosed
)

// errNodeAbandoned names a join that the host program gave up before
// the wait for the tailnet started.
var errNodeAbandoned = errors.New("the host program closed the node before the tailnet wait")

// trackedNode holds the overlay state of one embedded node.
type trackedNode struct {
	// logFile is the write end of the log route of the host program,
	// or nil.
	logFile *os.File
	// cancel ends the context of the up call in flight, or nil.
	cancel context.CancelFunc
	// phase is the lifecycle position of the node.
	phase nodePhase
	// closeRequested holds the close of a node that the host program
	// gave up while the start of the server ran. TsnetUpTracked reads
	// the flag after the start and performs the close itself.
	closeRequested bool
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
		t = &trackedNode{}
		trackedNodes.m[sd] = t
	}
	return t
}

// serverPresent reports whether the server table still holds sd.
func serverPresent(sd C.int) bool {
	servers.mu.Lock()
	defer servers.mu.Unlock()
	return servers.m[sd] != nil
}

// trackLogFile records the log file of sd and returns the file of the
// call before, or nil. The caller closes the returned file.
func trackLogFile(sd C.int, f *os.File) *os.File {
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	t := trackedLocked(sd)
	old := t.logFile
	t.logFile = f
	return old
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
// A node in the starting phase stays in both tables: the upstream
// forbids a close before or with the start of the server. The function
// records the close in that case, and it reports the close as pending.
// TsnetUpTracked performs the close after the start.
//
// The caller then holds the two values alone, so it reads the record
// fields without the lock.
func takeNodeForClose(sd C.int) (s *server, t *trackedNode, pending bool) {
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	t = trackedNodes.m[sd]
	if t != nil && t.phase == phaseStarting {
		t.closeRequested = true
		return nil, nil, true
	}
	if t != nil {
		t.phase = phaseClosed
		delete(trackedNodes.m, sd)
	}
	servers.mu.Lock()
	defer servers.mu.Unlock()
	s = servers.m[sd]
	if s != nil {
		delete(servers.m, sd)
	}
	return s, t, false
}

// closeNode closes one embedded node and its overlay state.
//
// The order is: cancel the up call, close the server, close the log
// file. The cancel lets a blocked up call return, so the calling
// thread of the host program ends. The close of the log file gives the
// reader of the host program the end of file.
//
// The function closes the server only when the start of the server
// returned without an error. A close of a server that never started
// reads an empty subsystem table.
//
// Known upstream gap: a start that fails after the netstack creation
// leaves the netstack open (tsnet.go:679-885). The error pool of the
// start closes the log buffer, the network monitor, the dialer, and
// the local API listener, but it never registers netstack.Close. This
// overlay must not close the server on that path: the rest of the
// subsystem table is already closed. The gap belongs to the upstream
// package, and this file does not try to fix it.
//
// It returns 0 on success and -1 when the close of the server failed.
func closeNode(s *server, t *trackedNode) C.int {
	if t == nil {
		return 0
	}
	rc := C.int(0)
	if t.cancel != nil {
		t.cancel()
	}
	if s != nil && t.phase == phaseStarted {
		if err := s.s.Close(); err != nil {
			rc = -1
		}
	}
	if t.logFile != nil {
		t.logFile.Close()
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
// It returns 0 on success, EBADF for an unknown server, and -1 for an
// error. A caller reads the detail with tsnet_errmsg.
//
//export TsnetUpTracked
func TsnetUpTracked(sd C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	if !beginStart(sd) {
		// The host program gave the node up before the start. The
		// close of TsnetCloseAlways did nothing, so it runs here.
		left, record, _ := takeNodeForClose(sd)
		closeNode(left, record)
		return s.recErr(errNodeAbandoned)
	}

	startErr := s.s.Start()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if !finishStart(sd, startErr == nil, cancel) {
		// The host program gave the node up while the start ran. The
		// close waited for this point, so it runs here.
		if startErr == nil {
			s.started = true
		}
		left, record, _ := takeNodeForClose(sd)
		closeNode(left, record)
		if startErr != nil {
			return s.recErr(startErr)
		}
		return s.recErr(errNodeAbandoned)
	}
	if startErr != nil {
		return s.recErr(startErr)
	}
	s.started = true

	_, err := s.s.Up(ctx)
	return s.recErr(err)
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
	s, t, pending := takeNodeForClose(sd)
	if pending {
		return 0
	}
	if s == nil && t == nil {
		return C.EBADF
	}
	return closeNode(s, t)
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
