// SPDX-License-Identifier: MIT OR Apache-2.0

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
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"

	"tailscale.com/derp/derpserver"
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

// testRelays keeps each test relay server, so the collector of the
// runtime never takes one. A test relay lives until the process ends.
// The mutex of tailcatTable covers the slice.
var testRelays []*httptest.Server

// TailcatTestRelayStart starts one relay server and one STUN server on
// the loopback address.
//
// Both take a free port. The JSON text of the relay region goes into
// regionOut, a buffer of regionLen bytes. The region names the relay
// server by its address, its two ports, and the hash of its
// certificate.
//
// It returns 0 on success. It returns -1 for a failed start, with the
// error text in errOut. It returns ERANGE when regionOut is too short.
//
//export TailcatTestRelayStart
func TailcatTestRelayStart(regionOut *C.char, regionLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	d := derpserver.New(key.NewNode(), logger.Discard)
	hs := httptest.NewUnstartedServer(derpserver.Handler(d))
	// The relay protocol upgrades an HTTP/1.1 connection. HTTP/2 stays
	// off, as on a relay server of the library.
	hs.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	hs.Config.ErrorLog = logger.StdLogger(logger.Discard)
	hs.StartTLS()
	stunConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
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
			HostName:   "127.0.0.1",
			IPv4:       "127.0.0.1",
			IPv6:       "none",
			DERPPort:   hs.Listener.Addr().(*net.TCPAddr).Port,
			STUNPort:   stunConn.LocalAddr().(*net.UDPAddr).Port,
			STUNTestIP: "127.0.0.1",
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
	testRelays = append(testRelays, hs)
	tailcatTable.mu.Unlock()
	return 0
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

// tunnelDialHold holds one dial after the add of its secrets.
//
// A test of the scrub list reads the list while the dial stands there.
var tunnelDialHold testHold

// holdTunnelDial holds one dial until the test releases it.
func holdTunnelDial() {
	tunnelDialHold.enter(0)
}

// TailcatTestDialHoldArm holds the next dial after the add of its
// secrets.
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
