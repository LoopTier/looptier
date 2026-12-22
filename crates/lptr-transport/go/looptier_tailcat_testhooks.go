// SPDX-License-Identifier: Apache-2.0
//
// Parts of this file follow cmd/tailcat/tailcat.go and internal/capitest/main.go of Tailcat.
// Copyright (c) 2020 Tailscale Inc & contributors. License: BSD-3-Clause.
//
// Parts of this file follow tstest/integration/integration.go of Tailscale.
// Copyright (c) 2020 Tailscale Inc & contributors. License: BSD-3-Clause.
// The file THIRD-PARTY.md holds the license text.

//go:build looptier_tailcat && looptier_testhooks

// An overlay file for the libtailscale c-archive: the test relay
// server of the tunnel tests.
//
// A test of the tunnel needs a relay server, and no test may reach a
// public one. This file starts a relay server and a STUN server on the
// loopback address, inside the test process. The relay server speaks
// TLS with a certificate that it signs itself. The region of the relay
// pins that certificate by its hash. The clients therefore keep the
// check of the certificate on.
//
// The build script passes both tags for the tests of this crate with
// the cargo feature net-tailcat. No other build holds this file.
package main

//#include "errno.h"
import "C"

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// testRelayRegionID is the region number of the test relay server.
//
// A zero region number stops the start of a tunnel server, so the
// region needs a number of its own.
const testRelayRegionID = 900

// testRelay is one test relay server and the listener under its TLS
// layer.
type testRelay struct {
	hs *httptest.Server
	ln *relayListener
}

// testRelays keeps each test relay server by its relay port, so the
// collector of the runtime never takes one. A test relay lives until
// the process ends. The mutex of tailcatTable covers the map.
var testRelays map[int]*testRelay

// relayListener is the TCP listener of a test relay server. A test can
// take the relay down and bring it back.
//
// While the relay is down, the listener closes each new connection at
// once. The take-down also closes each open connection of the relay.
// The relay server then carries nothing, as a relay server that is
// down. The port stays the same, so the relay comes back on the same
// address.
//
// A test can also stop the relay. The stop closes the socket and each
// open connection, so a new connection gets no answer from the port.
// The start opens a new socket on the same address. An accept waits
// while the relay is stopped, so the HTTP server keeps its listener.
//
// The mutex covers the down mark, the socket, the wake channel, the
// close mark, and the list of the connections. An accept reads the
// mark and adds its connection in one section. The take-down and the
// stop therefore see each connection that an accept added.
type relayListener struct {
	// live is the open socket. It is nil while the relay is stopped.
	live net.Listener
	// addr is the address of the first socket. A start binds it again.
	addr   net.Addr
	mu     sync.Mutex
	down   bool
	conns  map[*relayConn]bool
	closed bool
	// wake closes at the start or the close after a stop. It is nil
	// while the relay runs.
	wake chan struct{}
}

// relayConn is one connection of a relay listener.
type relayConn struct {
	net.Conn
	l *relayListener
}

// Close closes the connection and forgets it.
func (c *relayConn) Close() error {
	c.l.mu.Lock()
	delete(c.l.conns, c)
	c.l.mu.Unlock()
	return c.Conn.Close()
}

// Accept gives the next connection. It closes each connection that
// comes while the relay is down. While the relay is stopped, it waits
// for the start or the close.
func (l *relayListener) Accept() (net.Conn, error) {
	for {
		l.mu.Lock()
		live, wake, closed := l.live, l.wake, l.closed
		l.mu.Unlock()
		if closed {
			return nil, net.ErrClosed
		}
		if live == nil {
			<-wake
			continue
		}
		conn, err := live.Accept()
		if err != nil {
			l.mu.Lock()
			stopped := l.live != live && !l.closed
			l.mu.Unlock()
			if stopped {
				continue
			}
			return nil, err
		}
		c := &relayConn{Conn: conn, l: l}
		l.mu.Lock()
		if l.down || l.live != live {
			l.mu.Unlock()
			conn.Close()
			continue
		}
		// The test build can hold the accept here, after the read of
		// the mark and before the add.
		relayAcceptHold.enter(0)
		if l.conns == nil {
			l.conns = map[*relayConn]bool{}
		}
		l.conns[c] = true
		l.mu.Unlock()
		return c, nil
	}
}

// setDown takes the relay down or brings it back. The take-down closes
// each open connection.
func (l *relayListener) setDown(down bool) {
	l.mu.Lock()
	l.down = down
	if !down {
		l.mu.Unlock()
		return
	}
	open := make([]*relayConn, 0, len(l.conns))
	for c := range l.conns {
		open = append(open, c)
	}
	l.mu.Unlock()
	for _, c := range open {
		c.Close()
	}
}

// Addr gives the address of the first socket, also while the relay is
// stopped.
func (l *relayListener) Addr() net.Addr {
	return l.addr
}

// Close closes the socket and ends each accept, also an accept that
// waits for a start.
func (l *relayListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.wake != nil {
		close(l.wake)
		l.wake = nil
	}
	if l.live == nil {
		return nil
	}
	return l.live.Close()
}

// stop closes the socket and each open connection. A stopped relay
// stays stopped.
func (l *relayListener) stop() {
	l.mu.Lock()
	if l.live == nil || l.closed {
		l.mu.Unlock()
		return
	}
	l.live.Close()
	l.live = nil
	l.wake = make(chan struct{})
	open := make([]*relayConn, 0, len(l.conns))
	for c := range l.conns {
		open = append(open, c)
	}
	l.mu.Unlock()
	for _, c := range open {
		c.Close()
	}
}

// start opens a new socket on the address of the first socket, and
// wakes the waiting accept. A running relay stays as it is.
func (l *relayListener) start() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return net.ErrClosed
	}
	if l.live != nil {
		return nil
	}
	live, err := net.Listen(l.addr.Network(), l.addr.String())
	if err != nil {
		return err
	}
	l.live = live
	close(l.wake)
	l.wake = nil
	return nil
}

// relayAcceptHold holds one accept of a test relay after the read of
// its down mark. The add of its connection follows the hold.
var relayAcceptHold testHold

// TailcatTestRelayAcceptHoldArm holds the next accept of a test relay
// after the read of its down mark.
//
//export TailcatTestRelayAcceptHoldArm
func TailcatTestRelayAcceptHoldArm() C.int {
	return relayAcceptHold.arm(0)
}

// TailcatTestRelayAcceptHoldWait waits until the armed accept enters
// the hold.
//
// It returns 1 when the accept arrived inside boundMs milliseconds,
// and 0 when it did not.
//
//export TailcatTestRelayAcceptHoldWait
func TailcatTestRelayAcceptHoldWait(boundMs C.int) C.int {
	return relayAcceptHold.wait(boundMs)
}

// TailcatTestRelayAcceptHoldRelease lets the held accept go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TailcatTestRelayAcceptHoldRelease
func TailcatTestRelayAcceptHoldRelease() C.int {
	return relayAcceptHold.release()
}

// TailcatTestRelayStart starts one relay server and one STUN server on
// the IPv4 address in listen. A test passes the loopback address
// 127.0.0.1. The program of a live run passes an address of its host.
//
// Both take a free port. The JSON text of the relay region goes into
// regionOut, a buffer of regionLen bytes. The region names the relay
// server by its address, its two ports, and the hash of its
// certificate. The address is the host name and the IPv4 address of
// the node.
//
// It returns 0 on success. It returns -1 for a failed start or for an
// input that is no IPv4 address. The error text then goes into errOut.
// The text of a bad input does not repeat the input, so it fits a short
// buffer.
// It returns ERANGE when regionOut is too short.
//
//export TailcatTestRelayStart
func TailcatTestRelayStart(listen *C.char, regionOut *C.char, regionLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	ip, err := netip.ParseAddr(C.GoString(listen))
	if err != nil || !ip.Is4() || ip.IsUnspecified() {
		return failTailcat(errOut, errLen, errors.New("the listen address is no IPv4 address of a host"))
	}
	live, err := net.Listen("tcp4", netip.AddrPortFrom(ip, 0).String())
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	d := derpserver.New(key.NewNode(), logger.Discard)
	ln := &relayListener{live: live, addr: live.Addr()}
	hs := &httptest.Server{Listener: ln, Config: &http.Server{Handler: derpserver.Handler(d)}}
	// The relay protocol upgrades an HTTP/1.1 connection. HTTP/2 stays
	// off, as on a relay server of the library.
	hs.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	hs.Config.ErrorLog = logger.StdLogger(logger.Discard)
	hs.StartTLS()
	stunConn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		hs.Close()
		d.Close()
		return failTailcat(errOut, errLen, err)
	}
	go serveTestSTUN(stunConn)

	hash := sha256.Sum256(hs.Certificate().Raw)
	region := tailcfg.DERPRegion{
		RegionID:   testRelayRegionID,
		RegionCode: "test",
		Nodes: []*tailcfg.DERPNode{{
			Name:       "test1",
			RegionID:   testRelayRegionID,
			HostName:   ip.String(),
			IPv4:       ip.String(),
			IPv6:       "none",
			DERPPort:   hs.Listener.Addr().(*net.TCPAddr).Port,
			STUNPort:   stunConn.LocalAddr().(*net.UDPAddr).Port,
			STUNTestIP: ip.String(),
			CertName:   fmt.Sprintf("sha256-raw:%02x", hash),
		}},
	}
	text, err := json.Marshal(region)
	if err != nil {
		hs.Close()
		d.Close()
		stunConn.Close()
		return failTailcat(errOut, errLen, err)
	}
	if !writeCText(regionOut, regionLen, string(text)) {
		hs.Close()
		d.Close()
		stunConn.Close()
		return C.ERANGE
	}
	tailcatTable.mu.Lock()
	if testRelays == nil {
		testRelays = map[int]*testRelay{}
	}
	testRelays[region.Nodes[0].DERPPort] = &testRelay{hs: hs, ln: ln}
	tailcatTable.mu.Unlock()
	return 0
}

// TailcatTestRelaySetDown takes the test relay server on the relay
// port port down, for a down value other than zero. A zero value
// brings it back.
//
// It returns 0 on success, and EBADF for a port that names no test
// relay server.
//
//export TailcatTestRelaySetDown
func TailcatTestRelaySetDown(port C.int, down C.int) C.int {
	tailcatTable.mu.Lock()
	r := testRelays[int(port)]
	tailcatTable.mu.Unlock()
	if r == nil {
		return C.EBADF
	}
	r.ln.setDown(down != 0)
	return 0
}

// testRelayOf gives the test relay server on the relay port port. It
// gives nil for a port that names no test relay server.
func testRelayOf(port C.int) *testRelay {
	tailcatTable.mu.Lock()
	defer tailcatTable.mu.Unlock()
	return testRelays[int(port)]
}

// TailcatTestRelayStop stops the test relay server on the relay port
// port. The stop closes the port and each open connection, so a new
// connection gets no answer. The STUN server and the relay map stay as
// they are.
//
// It returns 0 on success, and EBADF for a port that names no test
// relay server.
//
//export TailcatTestRelayStop
func TailcatTestRelayStop(port C.int) C.int {
	r := testRelayOf(port)
	if r == nil {
		return C.EBADF
	}
	r.ln.stop()
	return 0
}

// TailcatTestRelayRestart starts the stopped test relay server on the
// relay port port again. The server keeps its address, its certificate,
// and its key.
//
// It returns 0 on success, and EBADF for a port that names no test
// relay server. It returns -1 for a failed start, with the error text
// in errOut.
//
//export TailcatTestRelayRestart
func TailcatTestRelayRestart(port C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	r := testRelayOf(port)
	if r == nil {
		return C.EBADF
	}
	if err := r.ln.start(); err != nil {
		return failTailcat(errOut, errLen, err)
	}
	return 0
}

// TailcatTestClientPing sends one meow ping of the library from a live
// client to its server, through the relay.
//
// The ping gives up after timeoutMs milliseconds, and the library adds
// its own bound of 10 s. The latency of the answer goes into
// latencyOut, in microseconds, when the pointer is not null.
//
// It returns 0 on success, and EBADF for an unknown handle. It returns
// -1 for a failed ping, with the error text in errOut.
//
//export TailcatTestClientPing
func TailcatTestClientPing(h C.int, timeoutMs C.int, latencyOut *C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	c := enterClient(h)
	if c == nil {
		return C.EBADF
	}
	defer c.gate.leave()
	ctx, cancel := context.WithTimeout(c.ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	res, err := c.c.Ping(ctx)
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	if latencyOut != nil {
		*latencyOut = C.int(res.Latency.Microseconds())
	}
	return 0
}

// TailcatTestClientForward asks the server of a live client to forward
// to a host address. The client sends one UDP datagram to 127.0.0.1 at
// udpPort through the server. It then dials 127.0.0.1 at tcpPort
// through the server.
//
// The dial gives up after timeoutMs milliseconds. A dial that connects
// sets connectedOut to 1 and closes the connection. A failed dial sets
// it to 0. The pointer connectedOut must not be null.
//
// It returns 0 when the datagram was sent, and EBADF for an unknown
// handle. It returns -1 for a failed send, with the error text in
// errOut.
//
//export TailcatTestClientForward
func TailcatTestClientForward(h C.int, tcpPort C.int, udpPort C.int, timeoutMs C.int, connectedOut *C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	c := enterClient(h)
	if c == nil {
		return C.EBADF
	}
	defer c.gate.leave()
	ctx, cancel := context.WithTimeout(c.ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	host := netip.MustParseAddr("127.0.0.1")
	pc, err := c.c.DialUDP(ctx, netip.AddrPortFrom(host, uint16(udpPort)))
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	_, err = pc.Write([]byte("forward"))
	pc.Close()
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	*connectedOut = 0
	conn, err := c.c.DialTCP(ctx, netip.AddrPortFrom(host, uint16(tcpPort)))
	if err == nil {
		*connectedOut = 1
		conn.Close()
	}
	return 0
}

// testTokenSpec is the input of TailcatTestToken.
//
// The region number names a region of the public relay map. The nodes
// are relay nodes in the JSON form of the relay map. A spec with nodes
// gives a token with one region of these nodes.
type testTokenSpec struct {
	RegionID int64               `json:"region_id"`
	Nodes    []*tailcfg.DERPNode `json:"nodes"`
}

// TailcatTestToken makes a token of the library from the JSON text of
// a testTokenSpec, with new keys. No server runs, and the call uses no
// network.
//
// It returns 0 on success, and ERANGE when the buffer is too short. It
// returns -1 for a spec that does not parse, with the error text in
// errOut.
//
//export TailcatTestToken
func TailcatTestToken(spec *C.char, out *C.char, outLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	if spec == nil {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: no token spec"))
	}
	var s testTokenSpec
	if err := json.Unmarshal([]byte(C.GoString(spec)), &s); err != nil {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: the token spec: %w", err))
	}
	ci := tailcat.ConnInfo{
		ServerPublic: tailcat.NodePublic{NodePublic: key.NewNode().Public()},
		PresharedKey: tailcat.NewPresharedKey(),
		RegionID:     tailcfg.DERPRegionID(s.RegionID),
	}
	if len(s.Nodes) > 0 {
		ci.Region = []*tailcfg.DERPRegion{{RegionID: testRelayRegionID, Nodes: s.Nodes}}
	}
	return textOut(out, outLen, string(ci.Addr()))
}

// serveTestSTUN answers each STUN binding request on conn.
func serveTestSTUN(conn *net.UDPConn) {
	buf := make([]byte, 64<<10)
	for {
		n, addr, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		tx, err := stun.ParseBindingRequest(buf[:n])
		if err == nil {
			conn.WriteToUDPAddrPort(stun.Response(tx, addr), addr)
		}
	}
}

// tunnelCallHold holds one call of a tunnel handle inside the gate of
// the handle.
//
// A test of the close needs a call that runs beside the close. The
// hold keeps the call at the point after its entry into the gate. The
// id of an arm is the handle of the call.
var tunnelCallHold testHold

// holdTunnelCall holds one call of the handle h until the test
// releases it.
func holdTunnelCall(h C.int) {
	tunnelCallHold.enter(uint64(h))
}

// TailcatTestCallHoldArm holds the next call of the handle h inside
// its gate.
//
// It returns 0 on success, and EBADF for a handle below one.
//
//export TailcatTestCallHoldArm
func TailcatTestCallHoldArm(h C.int) C.int {
	if h < 1 {
		return C.EBADF
	}
	return tunnelCallHold.arm(uint64(h))
}

// TailcatTestCallHoldWait waits until the armed call enters the hold.
//
// It returns 1 when the call arrived inside boundMs milliseconds, and
// 0 when it did not.
//
//export TailcatTestCallHoldWait
func TailcatTestCallHoldWait(boundMs C.int) C.int {
	return tunnelCallHold.wait(boundMs)
}

// TailcatTestCallHoldRelease lets the held call go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TailcatTestCallHoldRelease
func TailcatTestCallHoldRelease() C.int {
	return tunnelCallHold.release()
}

// TailcatTestRunningCalls gives the count of the calls of a handle
// that run now.
//
// The handle names a server or a client. A test of a blocked call
// reads the count before it closes the handle. The count shows that
// the call is inside its gate.
//
// It returns -1 for a handle that names nothing.
//
//export TailcatTestRunningCalls
func TailcatTestRunningCalls(h C.int) C.int {
	tailcatTable.mu.Lock()
	s := tailcatTable.servers[h]
	c := tailcatTable.clients[h]
	tailcatTable.mu.Unlock()
	switch {
	case s != nil:
		return C.int(s.gate.running())
	case c != nil:
		return C.int(c.gate.running())
	}
	return -1
}

// panicHandOff holds the hand-off point that fails its next call, or
// zero for none.
var panicHandOff atomic.Int32

// tunnelHandOff fails the call with a panic when the test armed its
// point. The call then holds each resource that it made, so the
// panic tests the roll-back of the call.
func tunnelHandOff(point int) {
	if panicHandOff.CompareAndSwap(int32(point), 0) {
		panic("the test hook failed the hand-off")
	}
}

// TailcatTestPanicNextHandOff fails the next call at one hand-off
// point with a panic.
//
// The point is 1 for the server start, 2 for the dial, and 3 for the
// accept. Each point stands after each resource of its call exists,
// and before the call gives the resource to the caller.
//
// It returns 0 on success, and EINVAL for an unknown point.
//
//export TailcatTestPanicNextHandOff
func TailcatTestPanicNextHandOff(point C.int) C.int {
	if point < handOffStart || point > handOffAccept {
		return C.EINVAL
	}
	panicHandOff.Store(int32(point))
	return 0
}

// TailcatTestTableSize gives the count of the servers and the clients
// of the table.
//
// A test of a failed call reads the count before and after the call.
// A failed call must leave no server and no client.
//
//export TailcatTestTableSize
func TailcatTestTableSize() C.int {
	tailcatTable.mu.Lock()
	defer tailcatTable.mu.Unlock()
	return C.int(len(tailcatTable.servers) + len(tailcatTable.clients))
}

// TailcatTestRouteLine writes one line through the log route of a
// server.
//
// The line takes the same path as a line of the library. A test of a
// full pipe writes many lines with it.
//
// It returns 0 on success, EBADF for an unknown handle, and -1 for a
// null text.
//
//export TailcatTestRouteLine
func TailcatTestRouteLine(h C.int, text *C.char) C.int {
	if text == nil {
		return -1
	}
	s := tailcatServerOf(h)
	if s == nil {
		return C.EBADF
	}
	s.route.logf("%s", C.GoString(text))
	return 0
}

// tunnelDialHold holds one dial that passed, after it left the gate of
// its client.
//
// A test of a removal beside a dial holds the dial there. The removal
// then closes the client before the dial returns its connection.
var tunnelDialHold testHold

// holdTunnelDial holds one dial until the test releases it.
func holdTunnelDial() {
	tunnelDialHold.enter(0)
}

// TailcatTestDialHoldArm holds the next dial that passes, before it
// returns.
//
//export TailcatTestDialHoldArm
func TailcatTestDialHoldArm() C.int {
	return tunnelDialHold.arm(0)
}

// TailcatTestDialHoldWait waits until the armed dial enters the hold.
//
// It returns 1 when the dial arrived inside boundMs milliseconds, and
// 0 when it did not.
//
//export TailcatTestDialHoldWait
func TailcatTestDialHoldWait(boundMs C.int) C.int {
	return tunnelDialHold.wait(boundMs)
}

// TailcatTestDialHoldRelease lets the held dial go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TailcatTestDialHoldRelease
func TailcatTestDialHoldRelease() C.int {
	return tunnelDialHold.release()
}

// tunnelAcceptHold holds one accept after the read of the client key.
//
// A test of a drop beside an accept holds the accept there. The drop
// then runs before the accept adds its connection.
var tunnelAcceptHold testHold

// holdTunnelAccept holds one accept until the test releases it.
func holdTunnelAccept() {
	tunnelAcceptHold.enter(0)
}

// TailcatTestAcceptHoldArm holds the next accept after the read of
// the client key.
//
//export TailcatTestAcceptHoldArm
func TailcatTestAcceptHoldArm() C.int {
	return tunnelAcceptHold.arm(0)
}

// TailcatTestAcceptHoldWait waits until the armed accept enters the
// hold.
//
// It returns 1 when the accept arrived inside boundMs milliseconds,
// and 0 when it did not.
//
//export TailcatTestAcceptHoldWait
func TailcatTestAcceptHoldWait(boundMs C.int) C.int {
	return tunnelAcceptHold.wait(boundMs)
}

// TailcatTestAcceptHoldRelease lets the held accept go on.
//
// It returns 0 on success and EBADF when no test armed the hold.
//
//export TailcatTestAcceptHoldRelease
func TailcatTestAcceptHoldRelease() C.int {
	return tunnelAcceptHold.release()
}

// waitingCloses counts the closes that wait for the calls of their
// handle.
var waitingCloses atomic.Int32

// noteCloseWait adds delta to the count of the waiting closes.
func noteCloseWait(delta int32) {
	waitingCloses.Add(delta)
}

// TailcatTestWaitingCloses gives the count of the closes that wait
// for the calls of their handle now.
//
// A test of the close reads the count before it checks that the close
// did not return. The count shows that the close reached its wait.
//
//export TailcatTestWaitingCloses
func TailcatTestWaitingCloses() C.int {
	return C.int(waitingCloses.Load())
}

// TailcatTestGoroutines gives the count of the goroutines of the Go
// runtime.
//
// A test of many relay checks reads the count before and after the
// checks. A check that leaves a goroutine makes the count grow.
//
//export TailcatTestGoroutines
func TailcatTestGoroutines() C.int {
	return C.int(runtime.NumGoroutine())
}

// tunnelCalls records the allow calls and the drop calls of the
// tunnel servers in their order. The mutex covers the slice.
var tunnelCalls struct {
	mu    sync.Mutex
	calls []byte
}

// noteTunnelCall records one allow call ('a') or drop call ('d').
func noteTunnelCall(kind byte) {
	tunnelCalls.mu.Lock()
	defer tunnelCalls.mu.Unlock()
	tunnelCalls.calls = append(tunnelCalls.calls, kind)
}

// TailcatTestCallOrder gives the allow calls and the drop calls since
// the last read, in their order, as a text. The text holds 'a' for an
// allow call and 'd' for a drop call. The read clears the record.
//
// A test of the order of a peer list reads the record after the call.
//
// It returns 0 on success, and ERANGE when the buffer is too short.
//
//export TailcatTestCallOrder
func TailcatTestCallOrder(out *C.char, outLen C.int) C.int {
	tunnelCalls.mu.Lock()
	calls := string(tunnelCalls.calls)
	tunnelCalls.calls = nil
	tunnelCalls.mu.Unlock()
	return textOut(out, outLen, calls)
}

// failingDrops counts the next drops that fail.
var failingDrops atomic.Int32

// tunnelDropFails reports whether the test failed this drop. Each call
// takes one of the armed failures.
func tunnelDropFails() bool {
	for {
		n := failingDrops.Load()
		if n <= 0 {
			return false
		}
		if failingDrops.CompareAndSwap(n, n-1) {
			return true
		}
	}
}

// TailcatTestFailNextDrops fails the next count drops, before each one
// changes anything.
//
// A test of a failed drop beside other drops arms one failure.
//
//export TailcatTestFailNextDrops
func TailcatTestFailNextDrops(count C.int) {
	failingDrops.Store(int32(count))
}

// TailcatTestKeptConns gives the count of the connection ids that a
// server keeps for the client key pub.
//
// A test of the prune of the list reads the count after some
// connections of the key ended.
//
// It returns -1 for an unknown handle and for a key text that is not
// valid.
//
//export TailcatTestKeptConns
func TailcatTestKeptConns(h C.int, pub *C.char) C.int {
	s := tailcatServerOf(h)
	if s == nil || pub == nil {
		return -1
	}
	var k key.NodePublic
	if err := k.UnmarshalText([]byte(C.GoString(pub))); err != nil {
		return -1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return C.int(len(s.conns[k]))
}

// The debug variable of the magic socket that turns off each direct
// path. The socket reads it at each path ping, so a change acts on a
// live tunnel.
const neverDirectVar = "TS_DEBUG_NEVER_DIRECT_UDP"

// TailcatTestForceRelay holds each tunnel of the process on the relay
// server while on is not 0. A value of 0 lifts the hold.
//
// The hold drops each path ping that does not pass the relay server.
// No direct path then forms, and a direct path ends at its next check.
// One end with the hold is enough: the other end gets no answer on a
// direct path. The hold also acts on a Tailscale node of the process.
//
// A test of a relayed tunnel sets the hold before its dial. A test of a
// move to a direct path lifts it later.
//
//export TailcatTestForceRelay
func TailcatTestForceRelay(on C.int) {
	value := ""
	if on != 0 {
		value = "true"
	}
	envknob.Setenv(neverDirectVar, value)
}

// TailcatTestHandleLast sets the last handle that the table gave, and
// gives the number that it replaced. A test sets a number near the
// limit to reach the refusal of a new handle.
//
//export TailcatTestHandleLast
func TailcatTestHandleLast(last C.int) C.int {
	tailcatTable.mu.Lock()
	defer tailcatTable.mu.Unlock()
	old := tailcatTable.next
	tailcatTable.next = last
	return old
}
