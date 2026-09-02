// SPDX-License-Identifier: MIT OR Apache-2.0

// An overlay file for the libtailscale c-archive.
//
// The upstream TsnetDial in third_party/libtailscale/tailscale.go dials
// with context.Background(), so the call never returns while the tsnet
// server retries a peer. The submodule points at the upstream commit,
// so this package adds the bounded form here instead. The build script
// of lptr-transport stages the submodule source and this file into one
// directory under OUT_DIR and builds the archive from there.
//
// The file declares package main, the package of the submodule, so it
// uses the server table, the error record, and the socket pair of the
// upstream file.
package main

//#include "errno.h"
import "C"

import (
	"context"
	"time"
)

// TsnetDialTimeout dials one address over the tsnet server of sd and
// gives up after timeoutMs milliseconds.
//
// The function mirrors the upstream TsnetDial. The only difference is
// the dial context: a timeout replaces context.Background(). A
// timeoutMs of zero or less means no timeout, which is the upstream
// behaviour.
//
// It returns 0 on success, EBADF for an unknown server, and -1 for a
// dial error. A caller reads the detail with tsnet_errmsg, exactly as
// after TsnetDial.
//
//export TsnetDialTimeout
func TsnetDialTimeout(sd C.int, network, addr *C.char, timeoutMs C.int, connOut *C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	ctx := context.Background()
	if timeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
		defer cancel()
	}
	netConn, err := s.s.Dial(ctx, C.GoString(network), C.GoString(addr))
	if err != nil {
		return s.recErr(err)
	}
	s.started = true
	if err := newConn(s, netConn, connOut); err != nil {
		return s.recErr(err)
	}
	return 0
}
