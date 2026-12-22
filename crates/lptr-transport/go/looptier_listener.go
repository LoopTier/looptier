// SPDX-License-Identifier: Apache-2.0
//
// Parts of this file follow tailscale.go of libtailscale.
// Copyright (c) Tailscale Inc & AUTHORS. License: BSD-3-Clause.
// The file THIRD-PARTY.md holds the license text.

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
// call closes the copy of the Go side after it reads the record. The
// host program closes the number of a dialed connection at the end of
// that connection. A later socket pair can take the free number, and
// the second record then hides the first one. The cleanup of the first
// connection finds the second record. It closes neither the Go end nor
// the connection.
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
// reports EBADF for a tracked listener. TsnetRemoteAddrTracked of this
// file answers for such a listener. It reads the connection record,
// and that record holds the connection of the tailnet itself.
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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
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
	// pending holds the Go copies of the descriptors that the send
	// path put on the socket, oldest first. Each copy stays open until
	// the accept call reads its record. The retirement closes every
	// copy.
	//
	// The copy keeps a second reference on a descriptor in flight. The
	// darwin collector of unix sockets scans the queued messages alone.
	// It misses a message that a receive has already taken off the
	// queue. Without a second reference, it can then flush the socket
	// of that descriptor. The accepted connection then reads the end of
	// file.
	pending []int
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
// does: both ends carry the close-on-exec flag (socketpair of the
// upstream fd_linux.go and fd_other.go). The host program can then
// poll the returned descriptor for a waiting connection. The Go side
// keeps a duplicate of that end under the table mutex. Every accept
// call works on a copy of that duplicate.
//
// A record with a nil listener carries no accept loop. The test hooks
// of this crate build such a record.
//
// It returns the record and 0 on success. It returns nil and -1 for a
// failed socket pair or a failed duplicate. The caller closes the
// listener on that path.
func newTrackedListener(s *server, ln net.Listener, listenerOut *C.int) (*trackedListener, C.int) {
	fds, err := socketpair()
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

// connIDBytes is the byte count of the record id on the socket pair
// of a listener.
//
// Each message of that pair carries one descriptor and this count of
// bytes. The receive call asks for the same count, so no message
// takes the bytes of the next one. A send of another size would break
// that frame.
const connIDBytes = 8

// frameTailBound bounds the wait for the rest of one record.
//
// The socket pair of a listener is a stream socket. One send call can
// therefore put a part of the frame on the socket, and the rest
// follows at once. The bound holds a wide margin over that time.
//
// A sequenced packet socket would carry each record whole. The
// AF_LOCAL domain of darwin supports the stream type and the datagram
// type alone. The pair therefore stays a stream socket on both
// platforms.
const frameTailBound = 2 * time.Second

// errShortFrame names a record that never arrived in full.
var errShortFrame = errors.New("the record of the connection arrived in part")

// errPartialFrame names a record that left this side in part.
//
// The socket of the pair then holds the head of a record. No later
// record can align with those bytes.
var errPartialFrame = errors.New("the record of the connection left in part")

// errNextRecord names a tail read that met the next record.
//
// The rights of that read name the descriptor of the next record. The
// rest of the record in hand therefore never arrived.
var errNextRecord = errors.New("the next record follows a record that arrived in part")

// errCutRights names a receive whose control part did not fit the
// buffer.
//
// The kernel sets MSG_CTRUNC for such a receive. The message then
// carries more descriptors than the buffer holds.
var errCutRights = errors.New("the control part of the record arrived cut")

// descriptorBytes is the size of one descriptor in a rights message.
var descriptorBytes = int(unsafe.Sizeof((C.int)(0)))

// rightsSlots is the count of descriptors that the control buffer of
// one receive holds.
//
// Each record of this file carries one descriptor. A sender can still
// put more descriptors into one rights message. The kernel of darwin
// installs every descriptor of the message in this process first. It
// then copies the control part into the buffer, and it cuts that part
// at the end of the buffer. A descriptor behind that end stays open,
// and this side has no number to close it.
//
// The buffer therefore holds the largest rights message of both
// kernels. Darwin sizes its per-message table for 512 descriptors
// (UIPC_MAX_CMSG_FD). Linux refuses a send with more than 253
// descriptors (SCM_MAX_FD). Linux also drops a descriptor behind the
// end of the buffer, so it leaves no descriptor open.
//
// A receive then gets every descriptor of a rights message with a
// number. The accept closes all of them when the count is not one.
// The flag check for MSG_CTRUNC stays as a second guard.
const rightsSlots = 512

// rightsBytes is the size of the control buffer of one receive.
//
// CmsgSpace adds the header and the alignment of the platform. The
// buffer therefore takes whole control messages. The size is about
// 2 KiB. The accept and the tail read each make one such buffer.
var rightsBytes = unix.CmsgSpace(rightsSlots * descriptorBytes)

// sendFrame sends one whole record with its descriptor.
//
// The first call carries the rights of the descriptor. A stream
// socket can take a part of the frame in that call. The rest of the
// frame then follows in plain writes. The rights ride on the first
// byte, so the later writes carry no control message.
//
// It returns nil when the whole frame reached the socket. It returns
// errPartialFrame when a part of the frame reached it. It returns the
// error of the failed call when no byte left this side.
func sendFrame(fd int, frame []byte, rights []byte) error {
	var sent int
	for {
		n, err := syscall.SendmsgN(fd, frame, rights, nil, 0)
		if errors.Is(err, syscall.EINTR) {
			// The call sent nothing, so the rights still wait.
			continue
		}
		if err != nil {
			return err
		}
		sent = n
		break
	}
	for sent < len(frame) {
		n, err := syscall.Write(fd, frame[sent:])
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			// The head of the record stands on the socket.
			return fmt.Errorf("%w: %v", errPartialFrame, err)
		}
		if n <= 0 {
			return errPartialFrame
		}
		sent += n
	}
	return nil
}

// readFrameTail reads the rest of one record from fd.
//
// The call polls the socket first, because a blocking read would
// stand there for the life of the listener. A frame that stops inside
// the bound gives errShortFrame.
//
// The read takes a control buffer of its own. Each record of this
// file carries its descriptor on the first byte of the record. Rights
// in this read therefore name the next record, and the rest of the
// record in hand never arrived. The call closes those descriptors and
// gives errNextRecord.
//
// The caller retires the socket pair on every error of this call. The
// stream of that pair then holds a part of a record. No later accept
// can align with it.
func readFrameTail(fd int, rest []byte) error {
	deadline := time.Now().Add(frameTailBound)
	oob := make([]byte, rightsBytes)
	for len(rest) > 0 {
		wait := time.Until(deadline)
		if wait <= 0 {
			return errShortFrame
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		ready, err := unix.Poll(fds, int(wait.Milliseconds()))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if ready == 0 {
			return errShortFrame
		}
		n, oobn, flags, _, err := syscall.Recvmsg(fd, rest, oob, acceptRecvFlags)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if oobn > 0 || flags&unix.MSG_CTRUNC != 0 {
			// The bytes belong to the next record. Every
			// descriptor of that record leaves here.
			received, _ := recordRights(oob[:oobn])
			closeReceived(received)
			return errNextRecord
		}
		if n == 0 {
			// The sender closed its end, so no byte can follow.
			return errShortFrame
		}
		rest = rest[n:]
	}
	return nil
}

// recordRights reads the descriptors of the control part of one
// receive.
//
// The function walks every control message of oob. It takes each
// whole descriptor of a rights message. A message of the accept path
// carries one descriptor. The walk still reads every message, so a
// message of another shape leaves no descriptor with a number open.
//
// The kernel of darwin can cut a message at the end of the buffer.
// The header of that message keeps its full length. The walk
// therefore reads each message up to the end of oob alone, and it
// stops after a cut message.
//
// It returns every descriptor that the walk found. The flag is true
// when oob holds one whole rights message with one descriptor, and no
// other message.
func recordRights(oob []byte) ([]int, bool) {
	header := unix.CmsgLen(0)
	var fds []int
	rights, others := 0, 0
	whole := true
	for off := 0; off+header <= len(oob); {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[off]))
		size := int(h.Len)
		if size < header {
			// The header names no length, so no next message can
			// be found.
			others++
			break
		}
		cut := size > len(oob)-off
		end := off + size
		if cut {
			end = len(oob)
		}
		if h.Level == unix.SOL_SOCKET && h.Type == unix.SCM_RIGHTS {
			rights++
			data := oob[off+header : end]
			if len(data)%descriptorBytes != 0 {
				whole = false
			}
			for i := 0; i+descriptorBytes <= len(data); i += descriptorBytes {
				fds = append(fds, int(int32(binary.NativeEndian.Uint32(data[i:]))))
			}
		} else {
			others++
		}
		if cut {
			whole = false
			break
		}
		off += unix.CmsgSpace(size - header)
	}
	return fds, whole && rights == 1 && others == 0 && len(fds) == 1
}

// closeReceived closes every descriptor of a refused message.
func closeReceived(fds []int) {
	for _, fd := range fds {
		syscall.Close(fd)
	}
}

// sendConnFd sends one connection descriptor to the host program.
//
// The message carries the id of the connection record beside the
// descriptor. The accept call reads that id, and it then names the
// record of the connection that it received.
//
// The function owns connFd from the call on. It puts connFd on the
// pending list of the record before the send. The copy therefore
// stays open while the message is in flight. The accept call closes
// it after it reads the record, and a retirement closes it too.
//
// The function takes the duplicate of the send end under the table
// mutex, and it sends outside the mutex. A retirement of the record
// therefore never closes the number under the send call. The send
// either reaches the socket of the listener, or it does not run.
//
// It returns nil when the whole record reached the socket. It returns
// errSendRefused for a retired record. It returns errPartialFrame
// when the head of the record reached the socket and the rest did
// not. On every error the function closes connFd, unless a retirement
// closed it first. The caller then retires the connection record.
func sendConnFd(l *trackedListener, connFd C.int, id uint64) error {
	trackedListeners.mu.Lock()
	if l.closed {
		trackedListeners.mu.Unlock()
		syscall.Close(int(connFd))
		return errSendRefused
	}
	dup, err := dupCloseOnExec(l.sendFd)
	if err != nil {
		trackedListeners.mu.Unlock()
		syscall.Close(int(connFd))
		l.logf("looptier.accept: dup: %v", err)
		return err
	}
	l.pending = append(l.pending, int(connFd))
	trackedListeners.mu.Unlock()
	defer syscall.Close(dup)

	var wire [connIDBytes]byte
	binary.LittleEndian.PutUint64(wire[:], id)
	rights := syscall.UnixRights(int(connFd))
	if err := sendFrame(dup, wire[:], rights); err != nil {
		// The host program closed its end of the pair, or the
		// retirement of the record shut the socket down. A record
		// that went in part ends here as well. The caller of a
		// record in part stops the forwarding of the listener.
		dropPending(l, int(connFd))
		l.logf("looptier.accept: sendmsg failed: %v", err)
		return err
	}
	return nil
}

// dropPending takes the copy fd off the pending list of l and closes
// it.
//
// A retirement of the record can close the copy first. The function
// then finds no entry, and it closes nothing. The number therefore
// closes one time, so a later descriptor with that number stays open.
func dropPending(l *trackedListener, fd int) {
	trackedListeners.mu.Lock()
	found := false
	for i, held := range l.pending {
		if held == fd {
			l.pending = append(l.pending[:i], l.pending[i+1:]...)
			found = true
			break
		}
	}
	trackedListeners.mu.Unlock()
	if found {
		syscall.Close(fd)
	}
}

// closeOldestPending closes the oldest copy on the pending list of l.
//
// The accept call runs it after it reads one whole record. The accept
// loop sends the records of a listener one at a time. The list
// therefore keeps the order of the socket, and the oldest copy
// belongs to the record in hand. A retirement can empty the list
// first. The function then closes nothing.
func closeOldestPending(l *trackedListener) {
	trackedListeners.mu.Lock()
	fd := -1
	if len(l.pending) > 0 {
		fd = l.pending[0]
		l.pending = l.pending[1:]
	}
	trackedListeners.mu.Unlock()
	if fd >= 0 {
		syscall.Close(fd)
	}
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
	// hostFd is the descriptor of the host program, or -1. The
	// accept call writes it for an accepted connection.
	hostFd C.int
	// once keeps the cleanup of this record to one run.
	once sync.Once
}

// trackedConns holds one record for each connection of a node.
//
// The table covers both paths. It holds the accepted connections and
// the dialed connections of every node of the process.
//
// The mutex covers the counter and the two maps. A copy goroutine
// takes the mutex at the end of its record only.
var trackedConns struct {
	mu   sync.Mutex
	next uint64
	m    map[uint64]*trackedConn
	// byHostFd names each accepted record by the descriptor of the
	// host program. TsnetRemoteAddrTracked reads the table with that
	// number. A dialed connection enters no such record.
	byHostFd map[C.int]*trackedConn
}

// acceptRecvFlags are the flags of each receive of the accept path.
//
// They are the upstream recvFlags without MSG_WAITALL. The accept
// path reads a short record with its own bound. So a receive must not
// wait for the whole record. On Linux the flags hold MSG_CMSG_CLOEXEC:
// the receive call sets the close-on-exec flag on each received
// descriptor. No moment then exists in which a child process of the
// host program can take that descriptor. On macOS the flags are zero,
// and closeOnExec of the upstream source sets the flag after the
// receive.
const acceptRecvFlags = recvFlags &^ syscall.MSG_WAITALL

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
// A linger of zero or less gives the upstream close. A positive linger
// changes one case: the host program closes its end before the far
// end closes. The record then sends the end of the stream. It keeps
// the connection until the far end closes its side too. The bytes
// that the far end sends in that time go nowhere. The wait ends at the
// linger. So no queue of the connection loses the end of the stream.
// The end of the record shows that the far end read it.
//
// The caller gives the C end of the pair to the host program. The
// accept path sends that number, and the accept call closes the copy
// of the Go side. The dial path hands the number to the caller of the
// dial. A later socket pair can take the free number of either path.
// Such a socket reaches no record of this file.
//
// It returns the record and nil on success, and it writes the C end
// of the pair into connOut. It returns nil and the error of the failed
// step otherwise. The caller closes netConn on that path.
func newTrackedConn(netConn net.Conn, connOut *C.int, linger time.Duration) (*trackedConn, error) {
	// The upstream socketpair sets the close-on-exec flag on both ends.
	// On Linux the call that makes the pair sets it. On macOS the flag
	// follows the creation, under the read side of syscall.ForkLock.
	fds, err := socketpair()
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
	c := &trackedConn{
		id:      trackedConns.next,
		goEnd:   goEnd,
		netConn: netConn,
		hostFd:  -1,
	}
	trackedConns.m[c.id] = c
	trackedConns.mu.Unlock()

	go func() {
		// The note stands after the cleanup, so its count names a
		// goroutine that finished every step.
		defer noteCopyExit(c.id)
		defer c.cleanup()
		var b [connCopyBuffer]byte
		io.CopyBuffer(goEnd, netConn, b[:])
		if linger > 0 {
			// The host program can have closed its end, so the copy
			// stopped at a write. The read goes on up to the end of
			// the far side, or up to the deadline of the linger. A
			// copy that stopped at that end or at the deadline reads
			// it again at once.
			io.CopyBuffer(io.Discard, netConn, b[:])
		}
		// The host program reads the end of file on its own end.
		goEnd.CloseWrite()
		if cr, ok := netConn.(interface{ CloseRead() error }); ok {
			cr.CloseRead()
		}
	}()
	go func() {
		defer noteCopyExit(c.id)
		lingers := false
		defer func() {
			if !lingers {
				c.cleanup()
			}
		}()
		var b [connCopyBuffer]byte
		io.CopyBuffer(netConn, goEnd, b[:])
		goEnd.CloseRead()
		if cw, ok := netConn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		if linger > 0 {
			// The other goroutine ends the record at the end of the
			// far side, or at this deadline.
			netConn.SetReadDeadline(time.Now().Add(linger))
			lingers = true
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
		// The number of the host program can belong to a later
		// record: that side closes it without a call. The check
		// keeps the entry of the later record in place.
		if c.hostFd >= 0 && trackedConns.byHostFd[c.hostFd] == c {
			delete(trackedConns.byHostFd, c.hostFd)
		}
		trackedConns.mu.Unlock()
		c.goEnd.Close()
		c.netConn.Close()
		noteConnCleanup(c.id)
	})
}

// bindHostConn names the record of one accepted connection by the
// descriptor of the host program.
//
// The accept call receives its own copy of the descriptor. The number
// of that copy belongs to the host program. The record takes the
// number as a second key. TsnetRemoteAddrTracked then finds the
// record from the number of the accept.
//
// The function works under the table mutex. A record that left the
// table takes no key: the cleanup of that record already ran.
func bindHostConn(id uint64, hostFd C.int) {
	trackedConns.mu.Lock()
	defer trackedConns.mu.Unlock()
	c := trackedConns.m[id]
	if c == nil {
		return
	}
	if trackedConns.byHostFd == nil {
		trackedConns.byHostFd = map[C.int]*trackedConn{}
	}
	c.hostFd = hostFd
	trackedConns.byHostFd[hostFd] = c
}

// errSendRefused names a connection that never reached the host
// program.
var errSendRefused = errors.New("the host program took no connection of the listener")

// forwardOne gives one connection of the listener to the host
// program.
//
// The function is the whole forwarding step of the accept path. It
// builds the record of the connection first. It then sends the C end
// of the socket pair through the socket pair of the listener. The
// send keeps the copy of that number open until the accept call reads
// the record. The receiver holds its own copy from that point on.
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
// It returns nil when the connection reached the host program. It
// returns errPartialFrame when the record of the connection left in
// part. The caller stops the forwarding of that listener on that
// error.
func forwardOne(l *trackedListener, netConn net.Conn) error {
	var connFd C.int
	c, err := newTrackedConn(netConn, &connFd, 0)
	if err != nil {
		netConn.Close()
		return err
	}
	noteForwardedConn(c.id, connFd)
	// The test build holds the step here, between the record and the
	// send. A test of a failed send retires the listener at that
	// point.
	holdForward()
	// The send owns the copy of the descriptor from here on.
	if err := sendConnFd(l, connFd, c.id); err != nil {
		// The descriptor never left this side, or the record left
		// in part. The host program cannot serve the connection on
		// either path.
		c.cleanup()
		return err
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
//
// A record that left in part also ends the loop. The socket of the
// pair holds the head of that record, and no later record can align
// with it. The retirement then closes the pair.
func forwardAccepts(ld C.int, l *trackedListener) {
	defer retireListener(ld, l)
	for {
		netConn, err := l.ln.Accept()
		if err != nil {
			return
		}
		if err := forwardOne(l, netConn); err != nil {
			l.logf("looptier.accept: forward: %v", err)
			if errors.Is(err, errPartialFrame) {
				return
			}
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
// The function also closes every pending copy of a record that no
// accept read. It closes no descriptor of the host program. That side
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
		// The close of the pair ends every record in flight. The Go
		// copies of those records close with it.
		for _, fd := range held.pending {
			syscall.Close(fd)
		}
		held.pending = nil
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
// The message of the accept path carries the id of the connection
// record. The function names the record of the received descriptor
// with that id. TsnetRemoteAddrTracked then answers for the
// connection.
//
// The socket of the pair is a stream socket, so one receive can hold
// a part of the record. The function reads the rest of the record
// before it answers. A record that stays short retires the
// connection of that record, and the call reports the error.
//
// A short record and a message of another shape both leave bytes
// without an owner on the socket. The function therefore retires the
// listener on those two paths. The pair closes, every waiting accept
// gets an error, and no later accept starts inside a record. The
// accept loop of the listener ends at the close of the pair.
//
// A message of another shape carries no rights, cut rights, or rights
// with a descriptor count other than one. The function closes every
// descriptor of that message that has a number on this side. It then
// retires the listener.
//
// A whole record ends the second reference of the send path. The
// function reads the record first. It then closes the oldest pending
// copy of the listener, and it names the record last.
//
// It returns 0 on success, EBADF for an unknown or retired listener,
// and -1 for a failed receive, a refused message, or a short record. A
// caller reads the detail with tsnet_errmsg.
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

	var wire [connIDBytes]byte
	buf := make([]byte, rightsBytes)
	n, oobn, flags, _, err := syscall.Recvmsg(fd, wire[:], buf, acceptRecvFlags)
	if err != nil {
		return l.recErr(err)
	}
	cut := flags&unix.MSG_CTRUNC != 0
	if n == 0 && oobn == 0 && !cut {
		// The retirement of the record shut the socket down, so the
		// receive ended without a message. The call below then finds
		// no record, and it does nothing.
		retireListener(ld, l)
		return l.recErr(errListenerClosed)
	}
	received, valid := recordRights(buf[:oobn])
	if cut || !valid {
		// The message holds no connection of this file. It carries no
		// rights, cut rights, or rights of another shape. Every
		// descriptor with a number leaves here first. The rest of the
		// message can stand on the socket, so the pair retires.
		closeReceived(received)
		refusal := errCutRights
		if !cut {
			refusal = fmt.Errorf("looptier: got %d descriptors, want 1", len(received))
		}
		l.logf("looptier.accept: refused record: %v", refusal)
		retireListener(ld, l)
		return l.recErr(refusal)
	}
	conn := received[0]
	// On Linux the receive set the close-on-exec flag, and the call
	// does nothing. On macOS the flag follows the receive here.
	closeOnExec(conn)

	// The socket carries a stream, so the receive above can hold a
	// part of the record. The rest of the record follows it.
	if err := readFrameTail(fd, wire[n:]); err != nil {
		// The record has no name without its id, so the connection
		// takes no host mapping. The close of the descriptor retires
		// that connection. The Go end of its pair then reads the end
		// of its stream, and the cleanup of the record runs.
		closeReceived(received)
		l.logf("looptier.accept: short record: %v", err)
		// The stream of the pair holds a part of a record. The pair
		// therefore ends here, and no later accept starts inside a
		// record.
		retireListener(ld, l)
		return l.recErr(err)
	}
	// The whole record arrived, and this side holds its own copy of
	// the descriptor. The copy of the send path can close now.
	closeOldestPending(l)
	bindHostConn(binary.LittleEndian.Uint64(wire[:]), C.int(conn))
	*connOut = (C.int)(conn)
	return 0
}

// TsnetRemoteAddrTracked names the peer of the accepted connection
// conn.
//
// The caller gives the descriptor of its own accept. The function
// reads the record of that connection, and it writes the address of
// the peer into buf. The address carries no port. The text always
// ends with a NUL byte.
//
// The address comes from the connection of the tailnet, so it names
// the peer that opened the connection. A responder of a ceremony
// records that address as the route back to the peer.
//
// The upstream TsnetGetRemoteAddr answers for an upstream listener
// alone. A tracked listener stands outside the upstream table, so
// that call reports EBADF for every connection of this file.
//
// It returns 0 on success. It returns EINVAL for an empty buffer. It
// returns EBADF for a connection without a record. It returns ERANGE
// for a buffer that is too short.
//
//export TsnetRemoteAddrTracked
func TsnetRemoteAddrTracked(conn C.int, buf *C.char, buflen C.size_t) C.int {
	if buf == nil || buflen == 0 {
		return C.EINVAL
	}
	out := unsafe.Slice((*byte)(unsafe.Pointer(buf)), buflen)
	out[0] = '\x00'

	trackedConns.mu.Lock()
	var addr net.Addr
	// The cleanup of a record takes this mutex before it closes the
	// connection. A record of the table therefore holds a connection
	// that is open for the whole read.
	if c := trackedConns.byHostFd[conn]; c != nil {
		addr = c.netConn.RemoteAddr()
	}
	trackedConns.mu.Unlock()
	if addr == nil {
		return C.EBADF
	}

	n := copy(out, addrWithoutPort(addr))
	if n >= len(out) {
		out[len(out)-1] = '\x00'
		return C.ERANGE
	}
	out[n] = '\x00'
	return 0
}

// addrWithoutPort renders one address without its port.
//
// A connection of the tailnet carries a TCP address, and the host
// part of that address names the peer. An address of another kind
// keeps its own text.
func addrWithoutPort(addr net.Addr) string {
	text := addr.String()
	if host, _, err := net.SplitHostPort(text); err == nil {
		return host
	}
	return text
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
