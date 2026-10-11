// SPDX-License-Identifier: MIT OR Apache-2.0

// An overlay file for the libtailscale c-archive: the peer subscription
// of an embedded node.
//
// `network peers --watch` follows the peers of a node. The node reports
// every change of its state and of its network map on the IPN bus. The
// host program gives this package the write end of a pipe. A goroutine
// watches the bus and writes one byte to the pipe per report that holds
// a state or a network map. The host reads the node once per byte. It
// never reads the node at an interval.
//
// The goroutine owns the write end and closes it at its end. The bus
// watch ends at the close of the node, and a write ends when the host
// closed its read end. The host then reads the end of the pipe.
package main

//#include "errno.h"
import "C"

import (
	"context"
	"os"

	"tailscale.com/ipn"
)

// peerReport is the byte that one report of the node writes.
const peerReport = 1

// TsnetWatchPeers starts the peer subscription of one node.
//
// fd is the write end of a pipe. The call takes it in every case: an
// error closes it at once. The answer is 0, or an error code of the
// node.
//
//export TsnetWatchPeers
func TsnetWatchPeers(sd C.int, fd C.int) C.int {
	out := os.NewFile(uintptr(fd), "peer-reports")
	s := getServer(sd)
	if s == nil {
		out.Close()
		return C.EBADF
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		out.Close()
		return s.recErr(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	watcher, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState|ipn.NotifyInitialNetMap)
	if err != nil {
		cancel()
		out.Close()
		return s.recErr(err)
	}
	go func() {
		defer cancel()
		defer watcher.Close()
		defer out.Close()
		for {
			notify, err := watcher.Next()
			if err != nil {
				return
			}
			if notify.State == nil && notify.NetMap == nil {
				continue
			}
			if _, err := out.Write([]byte{peerReport}); err != nil {
				return
			}
		}
	}()
	return 0
}
