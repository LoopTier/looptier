// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build looptier_tailcat

// An overlay file for the libtailscale c-archive: the tunnel server and
// the tunnel client of the Tailcat library.
//
// The Tailcat library joins the same Go archive as the tsnet node. One
// process then runs both stacks. The build script passes the Go build
// tag looptier_tailcat when the cargo feature net-tailcat is on. A
// build without that feature links no Tailcat code.
//
// This file holds the first three calls. The first starts a tunnel
// server with its listener. The second accepts one connection of that
// listener. The third dials through a tunnel client. A connection
// reaches the host program as the C end of a socket pair. A connection
// of the tsnet node has the same form (trackDialedConn of
// go/looptier_dial.go).
//
// The server and the client log nothing yet. Their lines can hold a
// key or a token, so they go nowhere until the log bridge takes them.
//
// Each call turns a panic of the library into an error value. A panic
// that crossed the C boundary would end the host process.
package main

//#include "errno.h"
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
	"unsafe"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
)

// tailcatServer is one tunnel server and the listener of its port.
type tailcatServer struct {
	srv *tailcat.Server
	ln  net.Listener
}

// tailcatTable holds the servers and the clients of the tunnel, by
// handle. A handle is a positive number that the table never gives
// twice.
var tailcatTable struct {
	mu      sync.Mutex
	next    C.int
	servers map[C.int]*tailcatServer
	clients map[C.int]*tailcat.Client
}

// newTailcatHandle gives the next handle. The caller holds the mutex.
func newTailcatHandle() C.int {
	tailcatTable.next++
	return tailcatTable.next
}

// writeCText writes text and a NUL byte into the buffer buf of n bytes.
//
// It returns false when the buffer is too short. The buffer then holds
// an empty text, if it has room for the NUL byte.
func writeCText(buf *C.char, n C.int, text string) bool {
	if buf == nil || n <= 0 {
		return false
	}
	out := unsafe.Slice((*byte)(unsafe.Pointer(buf)), int(n))
	if len(text) >= len(out) {
		out[0] = 0
		return false
	}
	copy(out, text)
	out[len(text)] = 0
	return true
}

// failTailcat writes the text of err into the error buffer and gives
// the error code -1.
func failTailcat(errOut *C.char, errLen C.int, err error) C.int {
	writeCText(errOut, errLen, err.Error())
	return -1
}

// recoverTailcat turns a panic of one call into the error code -1.
//
// A call defers it with a pointer to its own result.
func recoverTailcat(rc *C.int, errOut *C.char, errLen C.int) {
	if r := recover(); r != nil {
		*rc = failTailcat(errOut, errLen, fmt.Errorf("looptier: panic in the tunnel: %v", r))
	}
}

// TailcatServerStart starts one tunnel server and its listener.
//
// region is the JSON text of one relay region. The server then fetches
// no relay map. port is the TCP port of the listener. The server makes
// its own keys. The token of the server goes into tokenOut, a buffer
// of tokenLen bytes.
//
// It returns the handle of the server, a positive number. It returns
// -1 for a failed start, with the error text in errOut. A tokenOut that
// is too short also fails the start, and the server stops again.
//
//export TailcatServerStart
func TailcatServerStart(region *C.char, port C.int, tokenOut *C.char, tokenLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	if region == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no relay region"))
	}
	var reg tailcfg.DERPRegion
	if err := json.Unmarshal([]byte(C.GoString(region)), &reg); err != nil {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: the relay region: %w", err))
	}
	if port <= 0 || port > 65535 {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: the port %d is out of range", port))
	}
	srv := &tailcat.Server{Region: &reg, Logf: logger.Discard}
	if err := srv.Start(); err != nil {
		return failTailcat(errOut, errLen, err)
	}
	ln, err := srv.Listen(context.Background(), "tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		srv.Close()
		return failTailcat(errOut, errLen, err)
	}
	if !writeCText(tokenOut, tokenLen, string(srv.TailcatAddr())) {
		ln.Close()
		srv.Close()
		return failTailcat(errOut, errLen, errors.New("looptier: the token buffer is too short"))
	}
	tailcatTable.mu.Lock()
	defer tailcatTable.mu.Unlock()
	if tailcatTable.servers == nil {
		tailcatTable.servers = map[C.int]*tailcatServer{}
	}
	h := newTailcatHandle()
	tailcatTable.servers[h] = &tailcatServer{srv: srv, ln: ln}
	return h
}

// TailcatServerAccept takes one connection of the listener of a server.
//
// The call blocks until a client connects, or until the listener
// closes. The C end of the socket pair of the connection goes into
// connOut.
//
// It returns 0 on success. It returns EBADF for an unknown handle. It
// returns -1 for a failed accept, with the error text in errOut.
//
//export TailcatServerAccept
func TailcatServerAccept(h C.int, connOut *C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	tailcatTable.mu.Lock()
	s := tailcatTable.servers[h]
	tailcatTable.mu.Unlock()
	if s == nil {
		return C.EBADF
	}
	conn, err := s.ln.Accept()
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	if _, err := trackDialedConn(conn, connOut); err != nil {
		return failTailcat(errOut, errLen, err)
	}
	return 0
}

// TailcatDial makes a tunnel client for one token and dials one port
// of its server.
//
// The client makes its own key. The dial gives up after timeoutMs
// milliseconds. The C end of the socket pair of the connection goes
// into connOut. The handle of the client goes into clientOut. The
// client lives on after the call, because the connection needs it.
//
// It returns 0 on success. It returns -1 for a failed dial, with the
// error text in errOut. The client of a failed dial is closed.
//
//export TailcatDial
func TailcatDial(token *C.char, port C.int, timeoutMs C.int, connOut *C.int, clientOut *C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	if token == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no token"))
	}
	if port <= 0 || port > 65535 {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: the port %d is out of range", port))
	}
	if timeoutMs <= 0 {
		return failTailcat(errOut, errLen, errors.New("looptier: a dial needs a bound"))
	}
	c := &tailcat.Client{Server: tailcat.Addr(C.GoString(token)), Logf: logger.Discard}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	conn, err := c.DialTCPPort(ctx, uint16(port))
	if err != nil {
		c.Close()
		return failTailcat(errOut, errLen, err)
	}
	if _, err := trackDialedConn(conn, connOut); err != nil {
		c.Close()
		return failTailcat(errOut, errLen, err)
	}
	tailcatTable.mu.Lock()
	defer tailcatTable.mu.Unlock()
	if tailcatTable.clients == nil {
		tailcatTable.clients = map[C.int]*tailcat.Client{}
	}
	h := newTailcatHandle()
	tailcatTable.clients[h] = c
	*clientOut = h
	return 0
}
