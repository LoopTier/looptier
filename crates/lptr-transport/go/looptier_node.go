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
	"os"
	"sync"
)

// trackedNode holds the overlay state of one embedded node.
type trackedNode struct {
	// logFile is the write end of the log route of the host program,
	// or nil.
	logFile *os.File
	// cancel ends the context of the up call in flight, or nil.
	cancel context.CancelFunc
	// startOK reports that the start call of the server returned
	// without an error. The close of the vendored server reads the
	// subsystem table, so it needs a server that started.
	startOK bool
}

// trackedNodes holds one record for each node with overlay state.
var trackedNodes struct {
	mu sync.Mutex
	m  map[C.int]*trackedNode
}

// trackedLocked returns the record of sd and makes one when it is
// absent. The caller holds the lock.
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

// trackStarted records that the server of sd started, and keeps the
// cancel function of the up call in flight.
func trackStarted(sd C.int, cancel context.CancelFunc) {
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	t := trackedLocked(sd)
	t.startOK = true
	t.cancel = cancel
}

// takeTracked removes the record of sd and returns it, or nil.
//
// The caller then holds the record alone, so it reads the fields
// without the lock.
func takeTracked(sd C.int) *trackedNode {
	trackedNodes.mu.Lock()
	defer trackedNodes.mu.Unlock()
	t := trackedNodes.m[sd]
	if t != nil {
		delete(trackedNodes.m, sd)
	}
	return t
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
// It returns 0 on success, EBADF for an unknown server, and -1 for an
// error. A caller reads the detail with tsnet_errmsg.
//
//export TsnetUpTracked
func TsnetUpTracked(sd C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	if err := s.s.Start(); err != nil {
		return s.recErr(err)
	}
	s.started = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	trackStarted(sd, cancel)
	_, err := s.s.Up(ctx)
	return s.recErr(err)
}

// TsnetCloseAlways closes the node of sd whatever the up call does.
//
// The function takes the server out of the server table first, so a
// later tailscale_close finds no server and returns EBADF. The server
// therefore closes one time only.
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
// It returns 0 on success, EBADF for an unknown node, and -1 when the
// close of the server failed.
//
//export TsnetCloseAlways
func TsnetCloseAlways(sd C.int) C.int {
	servers.mu.Lock()
	s := servers.m[sd]
	if s != nil {
		delete(servers.m, sd)
	}
	servers.mu.Unlock()

	t := takeTracked(sd)
	if s == nil && t == nil {
		return C.EBADF
	}
	rc := C.int(0)
	if t != nil {
		if t.cancel != nil {
			t.cancel()
		}
		if s != nil && t.startOK {
			if err := s.s.Close(); err != nil {
				rc = -1
			}
		}
		if t.logFile != nil {
			t.logFile.Close()
		}
	}
	return rc
}
