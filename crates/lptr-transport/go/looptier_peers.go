// SPDX-License-Identifier: MIT OR Apache-2.0

// An overlay file for the libtailscale c-archive: the peer subscription
// of an embedded node.
//
// `network peers --watch` follows the peers of a node. The node reports
// every change of its state, its peers, its own node, and its health on
// the IPN bus. The host program gives this package the write end of a
// pipe. A goroutine watches the bus. It keeps the state, the peers, and
// the health of the messages, in the order of the messages. For each
// message with one of them it writes one frame to the pipe. A frame
// holds the state after that message, in the form of the status JSON.
// The host builds its update from the frame alone. It never reads the
// node after a message.
//
// The first message carries the status of the node with its peers. The
// later messages carry the changed peers as full nodes, the IDs of the
// removed peers, and the own node. The watch asks for no narrow peer
// patch. The node then sends each patch as a full node of a changed
// peer, so one rule covers each change.
//
// The messages that the watch reads carry no path. The goroutine
// therefore reads the status of the node once per frame. It copies the
// path fields of each peer into the frame. A change of a path with no
// message waits for the next message.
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
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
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
	// Peer holds the peers of the node, by node key.
	Peer map[string]peerFrameEntry
	// Health holds the text of each health warning.
	Health []string
}

// peerFrameEntry is one peer of a frame, with the fields of the status.
//
// The last four fields carry the path of the peer. They come from the
// status read of the frame, not from the bus message.
type peerFrameEntry struct {
	HostName     string
	DNSName      string
	TailscaleIPs []string
	Online       bool
	// CurAddr is the address of a direct path, or empty.
	CurAddr string
	// Relay is the region code of the DERP server of the peer.
	Relay string
	// PeerRelay is the address of a peer relay, or empty.
	PeerRelay string
	// Active tells whether the node sent a packet to the peer lately.
	Active bool
}

// pathReadBound is the bound of the status read of one frame.
const pathReadBound = 5 * time.Second

// withPaths returns the peers of base with the path fields of the
// current status of the node.
//
// A failed status read keeps the peers without a path. A peer that the
// status does not hold keeps no path either.
func withPaths(ctx context.Context, lc *local.Client, base map[string]peerFrameEntry) map[string]peerFrameEntry {
	if len(base) == 0 {
		return base
	}
	readCtx, cancel := context.WithTimeout(ctx, pathReadBound)
	defer cancel()
	st, err := lc.Status(readCtx)
	peers := make(map[string]peerFrameEntry, len(base))
	for key, entry := range base {
		peers[key] = entry
	}
	if err != nil {
		return peers
	}
	for nodeKey, ps := range st.Peer {
		key := nodeKey.String()
		entry, ok := peers[key]
		if !ok || ps == nil {
			continue
		}
		entry.CurAddr = ps.CurAddr
		entry.Relay = ps.Relay
		entry.PeerRelay = ps.PeerRelay
		entry.Active = ps.Active
		peers[key] = entry
	}
	return peers
}

// peerSet is the set of peers that the bus messages gave so far.
//
// The node names a removed peer by its node ID, and a frame lists a
// peer by its node key. The set therefore keeps the key of each ID.
type peerSet struct {
	byKey map[string]peerFrameEntry
	keyOf map[tailcfg.NodeID]string
}

// newPeerSet returns an empty set.
func newPeerSet() peerSet {
	return peerSet{byKey: map[string]peerFrameEntry{}, keyOf: map[tailcfg.NodeID]string{}}
}

// seed replaces the set with the peers of the first status.
func (ps *peerSet) seed(st *ipnstate.Status) {
	*ps = newPeerSet()
	for nodeKey, p := range st.Peer {
		if p == nil {
			continue
		}
		ps.put(p.NodeID, nodeKey.String(), peerFrameEntry{
			HostName:     p.HostName,
			DNSName:      p.DNSName,
			TailscaleIPs: tailscaleIPs(p.TailscaleIPs),
			Online:       p.Online,
		})
	}
}

// change adds a new peer, or replaces a peer with its new full node.
//
// The host name comes from the host info, as the status maps it.
func (ps *peerSet) change(n *tailcfg.Node) {
	if n == nil {
		return
	}
	addrs := make([]netip.Addr, 0, len(n.Addresses))
	for _, prefix := range n.Addresses {
		if prefix.IsSingleIP() {
			addrs = append(addrs, prefix.Addr())
		}
	}
	// A node without host info has no host name. The accessor of an
	// empty view would panic.
	host := ""
	if n.Hostinfo.Valid() {
		host = n.Hostinfo.Hostname()
	}
	ps.put(n.ID, n.Key.String(), peerFrameEntry{
		HostName:     host,
		DNSName:      n.Name,
		TailscaleIPs: tailscaleIPs(addrs),
		Online:       n.Online != nil && *n.Online,
	})
}

// put stores one peer under its ID and its key.
//
// A peer with a new node key drops the entry of its old key.
func (ps *peerSet) put(id tailcfg.NodeID, key string, entry peerFrameEntry) {
	if old, ok := ps.keyOf[id]; ok && old != key {
		delete(ps.byKey, old)
	}
	ps.keyOf[id] = key
	ps.byKey[key] = entry
}

// remove drops the peer of one node ID. An unknown ID changes nothing.
func (ps *peerSet) remove(id tailcfg.NodeID) {
	if key, ok := ps.keyOf[id]; ok {
		delete(ps.byKey, key)
		delete(ps.keyOf, id)
	}
}

// tailscaleIPs lists each Tailscale address of a peer as text, in the
// order of the node.
func tailscaleIPs(addrs []netip.Addr) []string {
	ips := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		if tsaddr.IsTailscaleIP(addr) {
			ips = append(ips, addr.String())
		}
	}
	return ips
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
	opts := ipn.NotifyInitialState | ipn.NotifyInitialStatus | ipn.NotifyPeerChanges |
		ipn.NotifyInitialHealthState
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
		// The peers of the messages so far, without a path.
		mapped := newPeerSet()
		for {
			notify, err := watcher.Next()
			if err != nil {
				return
			}
			peers := notify.InitialStatus != nil || len(notify.PeersChanged) > 0 ||
				len(notify.PeersRemoved) > 0 || notify.SelfChange != nil
			if notify.State == nil && notify.Health == nil && !peers {
				continue
			}
			if notify.State != nil {
				frame.BackendState = notify.State.String()
			}
			if notify.InitialStatus != nil {
				mapped.seed(notify.InitialStatus)
			}
			for _, n := range notify.PeersChanged {
				mapped.change(n)
			}
			for _, id := range notify.PeersRemoved {
				mapped.remove(id)
			}
			if notify.Health != nil {
				frame.Health = healthOf(notify.Health)
			}
			frame.Peer = withPaths(ctx, lc, mapped.byKey)
			if err := writeFrame(out, &frame); err != nil {
				return
			}
		}
	}()
	return 0
}
