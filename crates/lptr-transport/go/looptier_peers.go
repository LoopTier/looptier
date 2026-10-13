// SPDX-License-Identifier: MIT OR Apache-2.0

// An overlay file for the libtailscale c-archive: the peer subscription
// of an embedded node.
//
// `network peers --watch` follows the peers of a node. The node reports
// every change of its state, its network map, and its health on the IPN
// bus. The host program gives this package the write end of a pipe. A
// goroutine watches the bus. It keeps the state, the peers, and the
// health of the messages, in the order of the messages. For each
// message with one of the three it writes one frame to the pipe. A
// frame holds the state after that message, in the form of the status
// JSON. The host builds its update from the frame alone. It never reads
// the node after a message.
//
// The goroutine owns the write end and closes it at its end. The close
// path of the node cancels every bus watch of the node before it closes
// the tsnet server. The bus handler holds the local API server of the
// node, and the tsnet close waits for that server. A watch that ran on
// would therefore hold the close. A write also ends the goroutine when the host
// closed its read end. The host then reads the end of the pipe.
package main

//#include "errno.h"
import "C"

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"sort"
	"sync"

	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/netmap"
)

// peerWatches holds the cancel of each bus watch, by node handle.
var peerWatches struct {
	mu sync.Mutex
	m  map[C.int][]context.CancelFunc
}

// addPeerWatch keeps the cancel of one bus watch of the node of sd.
//
// It answers false when the server of sd is gone: the node closed. The
// caller then ends the watch itself. The lock of the watches stays held
// through the server lookup. A close that ends the watches of sd thus
// sees this cancel, or it runs before the lookup.
func addPeerWatch(sd C.int, cancel context.CancelFunc) bool {
	peerWatches.mu.Lock()
	defer peerWatches.mu.Unlock()
	if getServer(sd) == nil {
		return false
	}
	if peerWatches.m == nil {
		peerWatches.m = map[C.int][]context.CancelFunc{}
	}
	peerWatches.m[sd] = append(peerWatches.m[sd], cancel)
	return true
}

// endPeerWatches cancels every bus watch of the node of sd.
//
// The close path calls it after the server left the server table and
// before the close of the server. Each watch goroutine then ends and
// closes its pipe.
func endPeerWatches(sd C.int) {
	peerWatches.mu.Lock()
	cancels := peerWatches.m[sd]
	delete(peerWatches.m, sd)
	peerWatches.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// peerFrame is the state of the node after one bus message.
//
// The field names match the status JSON, so the host maps a frame with
// the functions that map a status.
type peerFrame struct {
	// BackendState is the name of the backend state.
	BackendState string
	// Peer holds the peers of the network map, by node key.
	Peer map[string]peerFrameEntry
	// Health holds the text of each health warning.
	Health []string
}

// peerFrameEntry is one peer of a frame, with the fields of the status.
type peerFrameEntry struct {
	HostName     string
	DNSName      string
	TailscaleIPs []string
	Online       bool
}

// peersOf maps the peers of a network map as the status maps them.
//
// The status lists each single Tailscale address of a peer, in the
// order of the node. The host name comes from the host info.
func peersOf(nm *netmap.NetworkMap) map[string]peerFrameEntry {
	peers := make(map[string]peerFrameEntry, len(nm.Peers))
	for _, p := range nm.Peers {
		ips := make([]string, 0, p.Addresses().Len())
		for i := range p.Addresses().Len() {
			addr := p.Addresses().At(i)
			if addr.IsSingleIP() && tsaddr.IsTailscaleIP(addr.Addr()) {
				ips = append(ips, addr.Addr().String())
			}
		}
		peers[p.Key().String()] = peerFrameEntry{
			HostName:     p.Hostinfo().Hostname(),
			DNSName:      p.Name(),
			TailscaleIPs: ips,
			Online:       p.Online().Get(),
		}
	}
	return peers
}

// healthOf lists the text of each warning of a health state, sorted.
func healthOf(st *health.State) []string {
	texts := make([]string, 0, len(st.Warnings))
	for _, warning := range st.Warnings {
		texts = append(texts, warning.Text)
	}
	sort.Strings(texts)
	return texts
}

// writeFrame writes one frame: a four-byte big-endian length and the
// JSON text of the frame.
func writeFrame(out *os.File, frame *peerFrame) error {
	body, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	buf := make([]byte, 4, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	_, err = out.Write(append(buf, body...))
	return err
}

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
	opts := ipn.NotifyInitialState | ipn.NotifyInitialNetMap | ipn.NotifyInitialHealthState
	watcher, err := lc.WatchIPNBus(ctx, opts)
	if err != nil {
		cancel()
		out.Close()
		return s.recErr(err)
	}
	if !addPeerWatch(sd, cancel) {
		cancel()
		watcher.Close()
		out.Close()
		return C.EBADF
	}
	go func() {
		defer cancel()
		defer watcher.Close()
		defer out.Close()
		frame := peerFrame{BackendState: ipn.NoState.String()}
		for {
			notify, err := watcher.Next()
			if err != nil {
				return
			}
			if notify.State == nil && notify.NetMap == nil && notify.Health == nil {
				continue
			}
			if notify.State != nil {
				frame.BackendState = notify.State.String()
			}
			if notify.NetMap != nil {
				frame.Peer = peersOf(notify.NetMap)
			}
			if notify.Health != nil {
				frame.Health = healthOf(notify.Health)
			}
			if err := writeFrame(out, &frame); err != nil {
				return
			}
		}
	}()
	return 0
}
