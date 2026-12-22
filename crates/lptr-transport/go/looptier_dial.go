// SPDX-License-Identifier: Apache-2.0
//
// Parts of this file follow tailscale.go of libtailscale.
// Copyright (c) Tailscale Inc & AUTHORS. License: BSD-3-Clause.
// The file THIRD-PARTY.md holds the license text.

// An overlay file for the libtailscale c-archive.
//
// The upstream TsnetDial in third_party/libtailscale/tailscale.go dials
// with context.Background(), so the call never returns while the tsnet
// server retries a peer. The submodule points at the upstream commit,
// so this package adds the bounded form here instead. The build script
// of lptr-transport stages the submodule source and this file into one
// directory under OUT_DIR and builds the archive from there.
//
// The dial of this file also owns its connection. The upstream newConn
// keys the record of a connection by the descriptor number of the host
// program. The host program closes that number at the end of the
// connection. A second dial can then take the number before the
// upstream cleanup of the first record runs. That record then holds
// the second connection. The first Go end and the first net.Conn stay
// open. The record of go/looptier_listener.go carries its own id
// instead, so the dial path uses that record.
//
// The dial of this file also stands under the lifecycle gate of its
// node. The upstream Server.Dial calls Server.Start (tsnet.go:214),
// and the upstream forbids a close before or with a start
// (tsnet.go:434). A dial that overlaps the close of its node breaks
// that rule. Its endpoint can also escape the stack close of the node
// (gvisor stack.go:1903). The gate of go/looptier_node.go admits a
// dial in the started phase only. The close of the node then waits
// for the dials in flight.
//
// The file declares package main, the package of the submodule, so it
// uses the server table, the error record, and the socket pair of the
// upstream file.
package main

//#include "errno.h"
import "C"

import (
	"context"
	"net"
	"time"
)

// trackDialedConn puts one dialed connection under the record table of
// the overlay.
//
// The function is the connection step of the dial path. It writes the
// C end of the socket pair of the connection into connOut. The host
// program owns that number, and the record owns the Go end and the
// connection. The record carries its own id, so a later dial with the
// same number keeps its own record.
//
// A test drives the same step through a test export. A live test of
// the dial path drives it through TsnetDialTimeout itself.
//
// It returns the id of the record on success. It closes netConn and
// returns the error of the failed step otherwise.
func trackDialedConn(netConn net.Conn, connOut *C.int) (uint64, error) {
	return trackConn(netConn, connOut, 0)
}

// trackConn is trackDialedConn with the linger of newTrackedConn. A
// tunnel connection takes a linger, and a connection of the tsnet node
// takes none.
func trackConn(netConn net.Conn, connOut *C.int, linger time.Duration) (uint64, error) {
	c, err := newTrackedConn(netConn, connOut, linger)
	if err != nil {
		netConn.Close()
		return 0, err
	}
	return c.id, nil
}

// TsnetDialTimeout dials one address over the tsnet server of sd and
// gives up after timeoutMs milliseconds.
//
// The function mirrors the upstream TsnetDial. Two differences stand.
// The dial context carries a timeout, where the upstream takes
// context.Background(). A timeoutMs of zero or less means no timeout,
// which is the upstream behaviour. The dial also stands under the
// lifecycle gate of its node.
//
// The gate admits a dial of a started node alone, and it counts the
// dial. The close of the node cancels the dial context and waits for
// that count. The dial context of the node is the parent of the
// timeout, so a close ends this call as well.
//
// The connection of the call takes the record of the overlay, not the
// number-keyed record of the upstream newConn.
//
// It returns 0 on success and EBADF for an unknown server. It returns
// ECANCELED for a node that the gate refuses. It gives the same code
// for a dial that the close of its node ended. It returns -1 for a
// dial error. A caller reads the detail with tsnet_errmsg, exactly as
// after TsnetDial.
//
//export TsnetDialTimeout
func TsnetDialTimeout(sd C.int, network, addr *C.char, timeoutMs C.int, connOut *C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	t, nodeCtx, ok := beginDial(sd)
	if !ok {
		// The node never started, or its close began. The call
		// touches the tsnet server of the node in neither case.
		return C.ECANCELED
	}
	defer endDial(t)
	// The test build holds the dial here, inside the gate. A test of
	// the gate then closes the node against a dial in flight.
	holdDial()

	ctx := nodeCtx
	if timeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
		defer cancel()
	}
	netConn, err := s.s.Dial(ctx, C.GoString(network), C.GoString(addr))
	if err != nil {
		if nodeCtx.Err() != nil {
			// The close of the node cancelled the dial context. The
			// dial ended for that close, not for a failure of the
			// node.
			s.recErr(errNodeAbandoned)
			return C.ECANCELED
		}
		return s.recErr(err)
	}
	s.started = true
	if _, err := trackDialedConn(netConn, connOut); err != nil {
		return s.recErr(err)
	}
	return 0
}
