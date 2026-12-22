// SPDX-License-Identifier: Apache-2.0
//
// Parts of this file follow tailscale.go of libtailscale.
// Copyright (c) Tailscale Inc & AUTHORS. License: BSD-3-Clause.
// The file THIRD-PARTY.md holds the license text.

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
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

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
// The route of the node is a logRoute, as the route of a tunnel server
// is. A reader that does not read therefore never blocks the node. The
// route writes each line with one call. Two goroutines therefore cannot
// mix the text and the line end of one line.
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
	open := func() *logRoute {
		r := newLogRoute(fd)
		made = r != nil
		if made {
			// The test build counts the files of the overlay. A test
			// of a rejected install asserts that the count stands.
			noteLogFileCreated()
		}
		return r
	}
	route := func(s *server, r *logRoute) {
		if r == nil {
			s.s.Logf = logger.Discard
			s.s.UserLogf = logger.Discard
			return
		}
		s.s.Logf = r.nodeLogf
		s.s.UserLogf = r.nodeLogf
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

// cleanLogLine removes the line end of one log line, and it escapes
// each NUL byte.
//
// The logger of the Tailscale library marks a structured line with
// the text "[v", a NUL byte, and "JSON]". The log service of
// Tailscale reads that mark. A log file of the host program must hold
// no NUL byte. A text tool reads a file with such a byte as binary
// data. The function therefore writes each NUL byte as the four characters
// "\x00".
func cleanLogLine(line string) string {
	line = strings.TrimRight(line, "\r\n")
	return strings.ReplaceAll(line, "\x00", `\x00`)
}

// logSecrets holds each secret that no log line of the tunnel may
// hold. A secret is a key, a pre-shared key, or a token.
//
// An owner adds its secrets at its start and removes them at its
// close. Two owners can share one secret, so the set counts the
// owners of each secret.
var logSecrets struct {
	mu sync.Mutex
	m  map[string]*logSecret
}

// logSecret is one secret of logSecrets.
type logSecret struct {
	owners int
	// forms holds the text forms of the secret that a log line can
	// carry. They are the raw bytes, both hex forms, and two base64
	// forms. A base64 form without padding also covers the padded
	// form.
	forms []string
}

// addLogSecrets puts each secret into the set. An empty secret stays
// out.
func addLogSecrets(secrets ...[]byte) {
	logSecrets.mu.Lock()
	defer logSecrets.mu.Unlock()
	if logSecrets.m == nil {
		logSecrets.m = map[string]*logSecret{}
	}
	for _, secret := range secrets {
		if len(secret) == 0 {
			continue
		}
		raw := string(secret)
		if entry, ok := logSecrets.m[raw]; ok {
			entry.owners++
			continue
		}
		low := hex.EncodeToString(secret)
		logSecrets.m[raw] = &logSecret{owners: 1, forms: []string{
			raw,
			low,
			strings.ToUpper(low),
			base64.RawStdEncoding.EncodeToString(secret),
			base64.RawURLEncoding.EncodeToString(secret),
		}}
	}
}

// removeLogSecrets takes one owner from each secret. A secret without
// an owner leaves the set.
func removeLogSecrets(secrets ...[]byte) {
	logSecrets.mu.Lock()
	defer logSecrets.mu.Unlock()
	for _, secret := range secrets {
		entry, ok := logSecrets.m[string(secret)]
		if !ok {
			continue
		}
		entry.owners--
		if entry.owners <= 0 {
			delete(logSecrets.m, string(secret))
		}
	}
}

// nodeKeyText matches the text form of a public node key: the prefix
// "nodekey:" and 64 hex digits.
//
// The tunnel library writes a node key in this form, such as in the line
// of a rejected client. The scrub drops each such line, also for a key
// that no allow list holds now.
var nodeKeyText = regexp.MustCompile(`nodekey:[0-9a-fA-F]{64}`)

// holdsLogSecret reports whether the text holds a secret of the set, or
// a node key in its text form.
//
// The function reads each text form of each secret. It also reads the
// content of each quoted text of the line, because a %q verb writes
// bytes with escapes.
//
// The scrub has four limits:
//
//   - It does not see a hex form with spaces between the bytes. The
//     verb "% x" writes that form.
//   - It does not see a part of a secret, such as a prefix.
//   - It does not see a secret that one call writes in two parts.
//   - It does not see a line from before the registration of the
//     secret.
//
// The library writes none of these forms today. A new log line of the
// library that holds a secret in such a form passes the scrub.
func holdsLogSecret(text string) bool {
	if nodeKeyText.MatchString(text) {
		return true
	}
	logSecrets.mu.Lock()
	defer logSecrets.mu.Unlock()
	if len(logSecrets.m) == 0 {
		return false
	}
	quoted := quotedTexts(text)
	for raw, entry := range logSecrets.m {
		for _, form := range entry.forms {
			if strings.Contains(text, form) {
				return true
			}
		}
		for _, q := range quoted {
			if strings.Contains(q, raw) {
				return true
			}
		}
	}
	return false
}

// quotedTexts gives the content of each Go quoted text in the line.
//
// A quote mark that starts no valid quoted text is skipped.
func quotedTexts(line string) []string {
	var texts []string
	for i := 0; i < len(line); i++ {
		if line[i] != '"' && line[i] != '`' {
			continue
		}
		prefix, err := strconv.QuotedPrefix(line[i:])
		if err != nil {
			continue
		}
		if text, err := strconv.Unquote(prefix); err == nil {
			texts = append(texts, text)
		}
		i += len(prefix) - 1
	}
	return texts
}

// keptLogLine gives the clean form of one line of the tunnel. It gives
// false for a line that holds a secret: the bridge drops that line.
func keptLogLine(text string) (string, bool) {
	if holdsLogSecret(text) {
		noteDroppedLogLine()
		return "", false
	}
	return cleanLogLine(text), true
}

// routeQueueLines is the count of lines that the queue of a route
// holds for its writer.
const routeQueueLines = 64

// routeSendBound is the longest time that one line waits for room in
// the queue of a route.
//
// A reader that does not read fills the pipe, and then the queue. The
// first line after that costs its writer this bound. The route then
// drops each line at once and counts it, until the pipe takes bytes
// again. The writer then writes one summary line with the count. A
// dropped line is no error.
const routeSendBound = 100 * time.Millisecond

// routeCloseBound is the longest wait of a route close for its writer.
// In that time, the writer writes the lines of the queue.
const routeCloseBound = time.Second

// logRoute is the log file of one tunnel server or of one node.
//
// A log line never blocks its owner. A call of the route puts the
// line into a queue. One writer goroutine writes the queue to the
// file. The route therefore holds no lock during a write to the pipe.
//
// A nil route discards each line. The route takes no line after its
// close.
type logRoute struct {
	f     *os.File
	lines chan string
	// done closes when the close of the route starts.
	done chan struct{}
	// exited closes when the writer goroutine ends.
	exited chan struct{}
	once   sync.Once
	// stalled is true after a line waited its bound. A stalled route
	// drops each line that finds the queue full. The writer clears the
	// flag when the pipe takes bytes again.
	stalled atomic.Bool
	// failed is true after a write of the writer failed. The writer
	// then ends, and the route drops each later line and counts it.
	failed atomic.Bool
	// dropped counts the lines that the route dropped since its last
	// summary line.
	dropped atomic.Int64
}

// newLogRoute makes a route on the file descriptor fd. A descriptor
// below zero gives a nil route. The Go runtime owns the descriptor
// after the call.
//
// The route puts the descriptor into the non-blocking mode. The file
// then joins the poller of the runtime. The close of the file then
// ends a write that waits for a full pipe.
func newLogRoute(fd C.int) *logRoute {
	if fd < 0 {
		return nil
	}
	// A descriptor that refuses the mode stays blocking. The route
	// works the same, but a close leaves a waiting write to the reader.
	syscall.SetNonblock(int(fd), true)
	f := os.NewFile(uintptr(fd), "log-route")
	if f == nil {
		return nil
	}
	r := &logRoute{
		f:      f,
		lines:  make(chan string, routeQueueLines),
		done:   make(chan struct{}),
		exited: make(chan struct{}),
	}
	go r.run()
	return r
}

// run writes each line of the queue to the file, until the close.
//
// After a write, it writes a summary line when the route dropped lines.
// At the close, it writes the lines that the queue still holds and the
// last summary line, and it ends. A failed write ends it as well, and it
// marks the route failed.
func (r *logRoute) run() {
	defer close(r.exited)
	for {
		select {
		case line := <-r.lines:
			_, err := io.WriteString(r.f, line)
			if err == nil {
				r.stalled.Store(false)
				err = r.writeDropped()
			}
			if err != nil {
				r.failed.Store(true)
				return
			}
		case <-r.done:
			for {
				select {
				case line := <-r.lines:
					if _, err := io.WriteString(r.f, line); err != nil {
						return
					}
				default:
					// The writer ends here, also after a failed write.
					_ = r.writeDropped()
					return
				}
			}
		}
	}
}

// writeDropped writes one summary line with the count of the dropped
// lines, and it starts the count again. A count of zero writes nothing.
// Only the writer of the route calls it.
func (r *logRoute) writeDropped() error {
	n := r.dropped.Swap(0)
	if n == 0 {
		return nil
	}
	_, err := fmt.Fprintf(r.f, "log route: dropped lines: %d\n", n)
	return err
}

// drop counts one line that the route dropped.
func (r *logRoute) drop() {
	r.dropped.Add(1)
	noteRouteDroppedLine()
}

// write puts one line of the tunnel into the queue, unless it holds a
// secret.
func (r *logRoute) write(text string) {
	if line, ok := keptLogLine(text); ok {
		r.enqueue(line)
	}
}

// enqueue puts one clean line into the queue. A line that finds no room
// inside routeSendBound is dropped and counted.
func (r *logRoute) enqueue(line string) {
	if r == nil {
		return
	}
	if r.failed.Load() {
		r.drop()
		return
	}
	line += "\n"
	select {
	case <-r.done:
		return
	case r.lines <- line:
		return
	default:
	}
	if r.stalled.Load() {
		r.drop()
		return
	}
	bound := time.NewTimer(routeSendBound)
	defer bound.Stop()
	select {
	case r.lines <- line:
	case <-r.done:
	case <-bound.C:
		r.stalled.Store(true)
		r.drop()
	}
}

// logf gives the route as a logger of the tunnel.
func (r *logRoute) logf(format string, args ...any) {
	r.write(fmt.Sprintf(format, args...))
}

// nodeLogf gives the route as the logger of a node.
//
// Each line passes cleanLogLine. The scrub of the tunnel does not read
// it. The host program removes the secrets of a node from its log.
func (r *logRoute) nodeLogf(format string, args ...any) {
	r.enqueue(cleanLogLine(fmt.Sprintf(format, args...)))
}

// close closes the file of the route. The reader of the other pipe
// end then sees the end of file.
//
// The close waits for the writer to write the queue, at most
// routeCloseBound. It then closes the file, and that close ends a
// write that waits for a full pipe. A close therefore returns inside
// the bound, also with a reader that reads nothing.
func (r *logRoute) close() {
	if r == nil {
		return
	}
	r.once.Do(func() {
		close(r.done)
		bound := time.NewTimer(routeCloseBound)
		select {
		case <-r.exited:
		case <-bound.C:
		}
		bound.Stop()
		r.f.Close()
	})
}
