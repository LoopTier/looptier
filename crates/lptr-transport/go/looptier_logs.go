// SPDX-License-Identifier: MIT OR Apache-2.0

// An overlay file for the libtailscale c-archive.
//
// The file holds the log policy of an embedded node: no upload, and
// one log route that covers both loggers of the tsnet server.
//
// The submodule points at the upstream commit, so this package adds
// these functions here instead. The build script of lptr-transport
// stages the submodule source and this file into one directory under
// OUT_DIR and builds the archive from there.
//
// The file declares package main, the package of the submodule, so it
// uses the server table of the upstream file.
package main

//#include "errno.h"
import "C"

import (
	"fmt"
	"io"
	"os"
	"strings"

	"tailscale.com/envknob"
	"tailscale.com/types/logger"
)

// init turns the log upload of every embedded node off.
//
// The tsnet server always builds a logtail uploader in its start
// function, and the uploader sends to the Tailscale log service. The
// upload stops when the no-logs-no-support knob is set: the log policy
// then gives the uploader a transport that answers each request with
// success and sends nothing.
//
// The knob reads the process environment. The c-archive runtime copies
// that environment when the archive loads, so a set from the host
// program after the load stays invisible to Go. The set therefore
// happens here, before any node exists.
//
// The function sets the knob only. It reads no environment variable,
// because a read in an init function is a fault in the vendored
// package.
func init() {
	envknob.SetNoLogsNoSupport()
}

// TsnetLogUploadDisabled reports the state of the log upload.
//
// It returns 1 when no embedded node uploads its log, and 0 when a
// node uploads. The host program asserts the value.
//
//export TsnetLogUploadDisabled
func TsnetLogUploadDisabled() C.int {
	if envknob.NoLogsNoSupport() {
		return 1
	}
	return 0
}

// TsnetSetLogFDTracked gives one node a log route on the file
// descriptor fd, and keeps the file for a later close.
//
// The upstream TsnetSetLogFD covers the backend logger only. The tsnet
// server holds a second logger for the lines that the user reads: the
// backend state, the login start, and the authentication URL. That
// logger falls back to the Go standard logger when it stays unset, and
// the lines then reach the process error output. They leave the route,
// the scrub, and the log record of the host program. This function
// therefore sets both loggers.
//
// The function writes each line with one call, so two goroutines
// cannot mix the text and the line end of one line.
//
// The Go runtime owns the descriptor after the call. TsnetCloseAlways
// closes the file, so the reader of the other pipe end sees the end of
// file.
//
// A descriptor below zero makes the node discard both logs. The
// function closes a file from an earlier call in that case.
//
// The test of the server and the install of the file stand under both
// table locks: installLogFile holds them for the whole step. A close
// of the node therefore stands either before this call or after it,
// and no log file stays without an owner.
//
// It returns 0 on success. It returns EBUSY for a node that already
// left its created phase. The install belongs to the setup of the
// node. It returns EBADF for an unknown server, and EBADF for a
// descriptor that gives no file.
//
//export TsnetSetLogFDTracked
func TsnetSetLogFDTracked(sd, fd C.int) C.int {
	// The file comes into being under the table locks only. A
	// descriptor of a node that a close already took must never become
	// a Go file: the caller owns that descriptor and closes it itself.
	made := false
	open := func() *os.File {
		if fd < 0 {
			return nil
		}
		f := os.NewFile(uintptr(fd), "logfd")
		made = f != nil
		if made {
			// The test build counts the files of the overlay. A test
			// of a rejected install asserts that the count stands.
			noteLogFileCreated()
		}
		return f
	}
	route := func(s *server, f *os.File) {
		if f == nil {
			s.s.Logf = logger.Discard
			s.s.UserLogf = logger.Discard
			return
		}
		write := func(format string, args ...any) {
			line := strings.TrimRight(fmt.Sprintf(format, args...), "\r\n")
			io.WriteString(f, line+"\n")
		}
		s.s.Logf = write
		s.s.UserLogf = write
	}
	if rc := installLogFile(sd, open, route); rc != 0 {
		return rc
	}
	if fd >= 0 && !made {
		// The node kept no file, so the caller still owns the
		// descriptor.
		return C.EBADF
	}
	return 0
}
