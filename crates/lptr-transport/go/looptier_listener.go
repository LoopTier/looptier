// SPDX-License-Identifier: MIT OR Apache-2.0

// An overlay file for the libtailscale c-archive.
//
// The file holds the listener of an embedded node: the accept path
// and the retirement of one listener.
//
// The upstream TsnetListen gives the host program one end of a socket
// pair. The upstream TsnetAccept then calls Recvmsg on that same
// number. The number belongs to the host program. A close on that
// side can free it while the accept call stands between the table
// lookup and the receive. Another socket then takes the number, and
// the accept call blocks on a socket of another owner.
//
// The upstream cleanup has the same shape on the send side. It closes
// the Go end of the pair without a sync with its sender goroutine.
//
// This file gives the Go side its own descriptors. One record holds a
// duplicate of the receive end, the send end, and a closed flag,
// under one mutex. Each accept call and each send call takes its own
// duplicate under that mutex and then works on the duplicate. A
// duplicate names the socket, not the number, so a close of any other
// copy leaves it alone. The retirement of a listener shuts the socket
// down first. A parked accept call and a blocked send call then both
// return.
//
// The file also owns the connections of the node. The upstream
// newConn keys its record by the descriptor number that it gives to
// the host program. Each path frees that number again. The accept
// loop closes its own copy after the send. The host program closes
// the number of a dialed connection at the end of that connection. A
// later socket pair can take the free number, and the second record
// then hides the first one. The cleanup of the first connection finds
// the second record. It closes neither the Go end nor the connection.
//
// The record of this file carries its own id instead. A counter gives
// the id, so no later connection can take it. The cleanup runs one
// time for one record, from the goroutine that ends first. Both paths
// of the node build such a record: the accept path in forwardOne, and
// the dial path in trackDialedConn.
//
// The Go end of one connection is a net.Conn of the runtime. A close
// of that end cancels a parked read of the copy goroutines. The
// half-close of one direction also names the socket, not the
// descriptor number of the moment.
//
// The submodule points at the upstream commit, so this package adds
// these functions here instead. The file declares package main, the
// package of the submodule. It therefore uses the server table and
// the error record of the upstream file.
//
// The listener record of this file stays out of the upstream listener
// table. The upstream TsnetGetRemoteAddr reads that table, so it
// reports EBADF for a tracked listener. The Rust crate binds no such
// call: it reads the peer address from the connection itself.
//
// The connection record of this file stays out of the upstream
// connection table in the same way. No exported function of the
// upstream file reads that table: the upstream cleanup of newConn is
// its only reader. The upstream TsnetGetRemoteAddr reads the listener
// tables alone.
package main

//#include "errno.h"
import "C"

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// errListenerClosed names an accept call that ended at the close of
// its listener.
var errListenerClosed = errors.New("the listener of the node closed")

// trackedListener holds the overlay state of one listener.
//
// The table mutex covers every field. A blocking call never holds
// that mutex. It takes a duplicate of recvFd or sendFd under the
// mutex, and it then works on the duplicate.
type trackedListener struct {
	// s is the node of the listener. It carries the error record.
	s *server
	// ln is the listener of the node, or nil for a record of a test.
	ln net.Listener
	// recvFd is the copy of the receive end of the socket pair. The
	// host program holds the other copy of that end.
	recvFd int
	// sendFd is the send end of the socket pair. The accept loop of
	// this file sends each connection descriptor through it.
	sendFd int
	// closed marks a retired record. A send and an accept both stop
	// at the flag.
	closed bool
}

// trackedListeners holds one record for each tracked listener.
//
// The key is the descriptor that the host program received. That
// number stays with the host program until the retirement of the
// record returns. No second record can take the same key.
var trackedListeners struct {
	mu sync.Mutex
	m  map[C.int]*trackedListener
}

// dupCloseOnExec duplicates fd and marks the duplicate close-on-exec.
//
// The duplicate names the same socket as fd. A close of fd, or of any
// other copy, therefore leaves the duplicate open. The close-on-exec
// flag keeps the duplicate out of a child process of the host
// program.
func dupCloseOnExec(fd int) (int, error) {
	return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
}

// newTrackedListener builds the record of one listener and gives the
// host program the receive end of its socket pair.
//
// The function makes the socket pair the way the upstream TsnetListen
// does. The host program can then poll the returned descriptor for a
// waiting connection. The Go side keeps a duplicate of that end under
// the table mutex. Every accept call works on a copy of that
// duplicate.
//
// A record with a nil listener carries no accept loop. The test hooks
// of this crate build such a record.
//
// It returns the record and 0 on success. It returns nil and -1 for a
// failed socket pair or a failed duplicate. The caller closes the
// listener on that path.
func newTrackedListener(s *server, ln net.Listener, listenerOut *C.int) (*trackedListener, C.int) {
	fds, err := syscall.Socketpair(syscall.AF_LOCAL, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, s.recErr(err)
	}
	fdC := C.int(fds[0])

	trackedListeners.mu.Lock()
	recvFd, err := dupCloseOnExec(fds[0])
	if err != nil {
		trackedListeners.mu.Unlock()
		syscall.Close(fds[0])
		syscall.Close(fds[1])
		return nil, s.recErr(err)
	}
	if trackedListeners.m == nil {
		trackedListeners.m = map[C.int]*trackedListener{}
	}
	l := &trackedListener{
		s:      s,
		ln:     ln,
		recvFd: recvFd,
		sendFd: fds[1],
	}
	trackedListeners.m[fdC] = l
	trackedListeners.mu.Unlock()

	*listenerOut = fdC
	return l, 0
}

// sendConnFd sends one connection descriptor to the host program.
//
// The function takes the duplicate of the send end under the table
// mutex, and it sends outside the mutex. A retirement of the record
// therefore never closes the number under the send call. The send
// either reaches the socket of the listener, or it does not run.
//
// It reports whether the descriptor reached the socket. The caller
// closes the connection on a false answer.
func sendConnFd(l *trackedListener, connFd C.int) bool {
	trackedListeners.mu.Lock()
	if l.closed {
		trackedListeners.mu.Unlock()
		return false
	}
	dup, err := dupCloseOnExec(l.sendFd)
	trackedListeners.mu.Unlock()
	if err != nil {
		l.logf("looptier.accept: dup: %v", err)
		return false
	}
	defer syscall.Close(dup)

	rights := syscall.UnixRights(int(connFd))
	if err := syscall.Sendmsg(dup, nil, rights, nil, 0); err != nil {
		// The host program closed its end of the pair, or the
		// retirement of the record shut the socket down.
		l.logf("looptier.accept: sendmsg failed: %v", err)
		return false
	}
	return true
}

// logf writes one line to the log route of the node.
func (l *trackedListener) logf(format string, args ...any) {
	if l.s == nil || l.s.s == nil || l.s.s.Logf == nil {
		return
	}
	l.s.s.Logf(format, args...)
}

// recErr records one error on the node of the listener.
func (l *trackedListener) recErr(err error) C.int {
	if l.s == nil {
		return -1
	}
	return l.s.recErr(err)
}

// connCopyBuffer is the buffer of one copy direction of a connection.
// The size is the one of the upstream newConn.
const connCopyBuffer = 1 << 16

// trackedConn holds the overlay state of one connection of a node.
//
// Both paths of a node build such a record. forwardOne builds the
// record of an accepted connection. trackDialedConn builds the record
// of a dialed connection.
//
// The id names the record. A counter gives it, so no later connection
// can take the id of this one.
type trackedConn struct {
	// id is the key of the record in the table.
	id uint64
	// goEnd is the Go end of the socket pair of the connection. The
	// two copy goroutines work on it. The runtime holds the
	// descriptor, so a close of this end cancels a parked read of
	// either goroutine.
	goEnd *net.UnixConn
	// netConn is the connection of the tailnet.
	netConn net.Conn
	// once keeps the cleanup of this record to one run.
	once sync.Once
}

// trackedConns holds one record for each connection of a node.
//
// The table covers both paths. It holds the accepted connections and
// the dialed connections of every node of the process.
//
// The mutex covers the counter and the map. A copy goroutine takes
// the mutex at the end of its record only.
var trackedConns struct {
	mu   sync.Mutex
	next uint64
	m    map[uint64]*trackedConn
}

// newTrackedConn makes the socket pair of one connection of the node.
//
// The function mirrors the upstream newConn. It makes a socket pair
// and starts two goroutines. One goroutine copies the bytes of the
// connection into the Go end. The other one copies the bytes of the
// Go end into the connection. The goroutine that ends first cleans
// the record up.
//
// The Go end of the pair becomes a net.Conn of the runtime. The
// runtime then owns that descriptor for the life of the record. Two
// properties follow. A close of the Go end cancels the parked read of
// the other goroutine. A close on one side therefore ends both
// directions. A half-close names the socket of the runtime, so no
// reused number can receive it.
//
// The caller gives the C end of the pair to the host program. The
// accept path sends that number and closes its own copy. The dial
// path hands the number to the caller of the dial. A later socket
// pair can take the free number of either path. Such a socket reaches
// no record of this file.
//
// It returns the record and nil on success, and it writes the C end
// of the pair into connOut. It returns nil and the error of the failed
// step otherwise. The caller closes netConn on that path.
func newTrackedConn(netConn net.Conn, connOut *C.int) (*trackedConn, error) {
	fds, err := syscall.Socketpair(syscall.AF_LOCAL, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	// FileConn duplicates the descriptor and gives the duplicate to
	// the poller of the runtime. The file therefore closes here, and
	// the record holds the duplicate alone.
	file := os.NewFile(uintptr(fds[1]), "looptier-conn")
	end, err := net.FileConn(file)
	file.Close()
	if err != nil {
		syscall.Close(fds[0])
		return nil, err
	}
	goEnd, ok := end.(*net.UnixConn)
	if !ok {
		end.Close()
		syscall.Close(fds[0])
		return nil, fmt.Errorf("looptier: the Go end is a %T, want a *net.UnixConn", end)
	}

	trackedConns.mu.Lock()
	if trackedConns.m == nil {
		trackedConns.m = map[uint64]*trackedConn{}
	}
	trackedConns.next++
	c := &trackedConn{id: trackedConns.next, goEnd: goEnd, netConn: netConn}
	trackedConns.m[c.id] = c
	trackedConns.mu.Unlock()

	go func() {
		// The note stands after the cleanup, so its count names a
		// goroutine that finished every step.
		defer noteCopyExit(c.id)
		defer c.cleanup()
		var b [connCopyBuffer]byte
		io.CopyBuffer(goEnd, netConn, b[:])
		// The host program reads the end of file on its own end.
		goEnd.CloseWrite()
		if cr, ok := netConn.(interface{ CloseRead() error }); ok {
			cr.CloseRead()
		}
	}()
	go func() {
		defer noteCopyExit(c.id)
		defer c.cleanup()
		var b [connCopyBuffer]byte
		io.CopyBuffer(netConn, goEnd, b[:])
		goEnd.CloseRead()
		if cw, ok := netConn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}()

	*connOut = C.int(fds[0])
	return c, nil
}

// cleanup closes the Go end and the connection one time.
//
// Both copy goroutines call it, and the first call does the work. A
// failed send calls it as well. The record leaves the table in that
// call. The id of the record names it, so a connection with the same
// descriptor number keeps its own record.
//
// The close of the Go end ends the other copy goroutine: the runtime
// cancels the parked read of that goroutine.
func (c *trackedConn) cleanup() {
	c.once.Do(func() {
		// The test build holds the cleanup here, in front of the
		// table. A test of a reused descriptor number then puts the
		// second record in place first.
		holdConnCleanup(c.id)
		trackedConns.mu.Lock()
		delete(trackedConns.m, c.id)
		trackedConns.mu.Unlock()
		c.goEnd.Close()
		c.netConn.Close()
		noteConnCleanup(c.id)
	})
}

// errSendRefused names a connection that never reached the host
// program.
var errSendRefused = errors.New("the host program took no connection of the listener")

// forwardOne gives one connection of the listener to the host
// program.
//
// The function is the whole forwarding step of the accept path. It
// builds the record of the connection first. It then sends the C end
// of the socket pair through the socket pair of the listener. It
// closes its own copy of that number last. The receiver holds its own
// copy after the send.
//
// One record covers every close. A failed socket pair leaves the
// close of netConn to this function. A failed send leaves it to the
// cleanup of the record. The Go end and the connection each close one
// time.
//
// The accept loop calls it for each connection. A test drives the
// same step through a test export. A live test of the accept path
// drives it through the accept loop itself.
//
// It returns nil when the connection reached the host program.
func forwardOne(l *trackedListener, netConn net.Conn) error {
	var connFd C.int
	c, err := newTrackedConn(netConn, &connFd)
	if err != nil {
		netConn.Close()
		return err
	}
	noteForwardedConn(c.id, connFd)
	// The test build holds the step here, between the record and the
	// send. A test of a failed send retires the listener at that
	// point.
	holdForward()
	// The receiver owns its own copy of the descriptor after the
	// send. This side closes its copy on both paths.
	defer syscall.Close(int(connFd))
	if !sendConnFd(l, connFd) {
		// The descriptor never left this side, so the host program
		// cannot serve the connection.
		c.cleanup()
		return errSendRefused
	}
	return nil
}

// forwardAccepts takes each connection of the listener and sends its
// descriptor to the host program.
//
// The loop ends at the first failed accept. A close of the listener
// makes that accept fail, so the retirement of the record ends the
// loop. The loop then retires its own record. A node close ends the
// listener without a call from the host program.
func forwardAccepts(ld C.int, l *trackedListener) {
	defer retireListener(ld, l)
	for {
		netConn, err := l.ln.Accept()
		if err != nil {
			return
		}
		if err := forwardOne(l, netConn); err != nil {
			l.logf("looptier.accept: forward: %v", err)
		}
	}
}

// retireListener takes the record of ld out of the table and closes
// the descriptors of the Go side.
//
// The order is fixed. The function marks the record closed. It shuts
// the two ends of the socket pair down, and it closes both ends. It
// closes the listener last. The shutdown reaches every duplicate of
// a socket. A parked accept call and a blocked send call therefore
// both return. The close of a number under such a call is safe: each
// call holds its own duplicate.
//
// The function closes no descriptor of the host program. That side
// closes its own copy after this function returns.
//
// The caller gives l to retire one known record, or nil to retire the
// record of ld whatever it holds. The accept loop passes its own
// record, so it can never retire a later listener.
//
// It returns 0 on success and EBADF for an unknown record.
func retireListener(ld C.int, l *trackedListener) C.int {
	trackedListeners.mu.Lock()
	held := trackedListeners.m[ld]
	if held == nil || (l != nil && held != l) {
		trackedListeners.mu.Unlock()
		return C.EBADF
	}
	delete(trackedListeners.m, ld)
	if !held.closed {
		held.closed = true
		syscall.Shutdown(held.recvFd, syscall.SHUT_RDWR)
		syscall.Shutdown(held.sendFd, syscall.SHUT_RDWR)
		syscall.Close(held.recvFd)
		syscall.Close(held.sendFd)
		held.recvFd = -1
		held.sendFd = -1
	}
	trackedListeners.mu.Unlock()

	if held.ln != nil {
		held.ln.Close()
	}
	return 0
}

// TsnetListenTracked listens on the tailnet with the node of sd.
//
// The function mirrors the upstream TsnetListen. The difference is
// the ownership of the accept path. The record of this file holds the
// descriptors of the Go side, and TsnetAcceptTracked works on a
// duplicate of them. The upstream form borrows the number of the host
// program for its receive call.
//
// The upstream form also holds a goroutine that reads the socket pair
// until the host program closes its end. This form needs no such
// goroutine. TsnetListenerCloseTracked retires the record, and the
// accept loop retires it after a close of the node.
//
// It returns 0 on success, EBADF for an unknown node, and -1 for a
// failed listen. A caller reads the detail with tsnet_errmsg.
//
//export TsnetListenTracked
func TsnetListenTracked(sd C.int, network, addr *C.char, listenerOut *C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	ln, err := s.s.Listen(C.GoString(network), C.GoString(addr))
	if err != nil {
		return s.recErr(err)
	}
	s.started = true

	l, rc := newTrackedListener(s, ln, listenerOut)
	if rc != 0 {
		ln.Close()
		return rc
	}
	go forwardAccepts(*listenerOut, l)
	return 0
}

// TsnetAcceptTracked takes one connection from the listener ld.
//
// The function looks the record up and takes a duplicate of the
// receive end. It releases the table mutex before the receive call.
// The receive therefore stands on a descriptor of the Go side. A
// close of the number of the host program cannot reach it. A socket
// that takes that number cannot reach it either.
//
// It returns 0 on success, EBADF for an unknown or retired listener,
// and -1 for a failed receive. A caller reads the detail with
// tsnet_errmsg.
//
//export TsnetAcceptTracked
func TsnetAcceptTracked(ld C.int, connOut *C.int) C.int {
	trackedListeners.mu.Lock()
	l := trackedListeners.m[ld]
	if l == nil || l.closed {
		trackedListeners.mu.Unlock()
		return C.EBADF
	}
	fd, err := dupCloseOnExec(l.recvFd)
	trackedListeners.mu.Unlock()
	if err != nil {
		return l.recErr(err)
	}
	defer syscall.Close(fd)

	// The test build holds the call here, between the duplicate and
	// the receive. The window is the one that the upstream form
	// leaves open.
	holdAccept()

	buf := make([]byte, unix.CmsgLen(int(unsafe.Sizeof((C.int)(0)))))
	_, oobn, _, _, err := syscall.Recvmsg(fd, nil, buf, 0)
	if err != nil {
		return l.recErr(err)
	}
	if oobn == 0 {
		// The retirement of the record shut the socket down, so the
		// receive ended without a message.
		return l.recErr(errListenerClosed)
	}
	scms, err := syscall.ParseSocketControlMessage(buf[:oobn])
	if err != nil {
		return l.recErr(err)
	}
	if len(scms) != 1 {
		return l.recErr(fmt.Errorf("looptier: got %d control messages, want 1", len(scms)))
	}
	fds, err := syscall.ParseUnixRights(&scms[0])
	if err != nil {
		return l.recErr(err)
	}
	if len(fds) != 1 {
		return l.recErr(fmt.Errorf("looptier: got %d descriptors, want 1", len(fds)))
	}
	*connOut = (C.int)(fds[0])
	return 0
}

// TsnetListenerCloseTracked retires the listener ld.
//
// The function ends every accept call of the listener. It stops the
// accept loop, and it closes the descriptors of the Go side. The host
// program closes its own descriptor after this call returns. That
// order keeps the number of the host program valid for the whole
// retirement.
//
// It returns 0 on success and EBADF for an unknown or retired
// listener.
//
//export TsnetListenerCloseTracked
func TsnetListenerCloseTracked(ld C.int) C.int {
	return retireListener(ld, nil)
}
