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
