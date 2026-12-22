// SPDX-License-Identifier: Apache-2.0
//
// Parts of this file follow tailcat.go of Tailcat.
// Copyright (c) 2020 Tailscale Inc & contributors. License: BSD-3-Clause.
// The file THIRD-PARTY.md holds the license text.

//go:build looptier_tailcat

// An overlay file for the libtailscale c-archive: the tunnel server and
// the tunnel client of the Tailcat library.
//
// The Tailcat library joins the same Go archive as the tsnet node. One
// process then runs both stacks. The build script passes the Go build
// tag looptier_tailcat when the cargo feature net-tailcat is on. A
// build without that feature links no Tailcat code.
//
// The file holds one call for each step of the tunnel. A server and a
// client each have a handle. One client carries many dials. A
// connection reaches the host program as the C end of a socket pair. A connection of the tsnet node has the
// same form (trackDialedConn of go/looptier_dial.go).
//
// The log lines of a server and of its clients go to the log route of
// the server. A line of the server starts with "tunnel server: ", and a
// line of a client starts with "tunnel client: ". They pass the bridge
// of go/looptier_logs.go. The bridge drops each line that holds a key or a token. The library also
// writes some lines through the standard Go logger. The init function
// of this file sends that logger to the same bridge.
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
	"io"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// tailcatMapFailed is the return code of a server start whose fetch of
// the relay map failed.
const tailcatMapFailed = -2

// The hand-off points of the calls that give a resource to the caller.
// The test build can fail a call at its point, after each resource of
// the call exists.
const (
	handOffStart = iota + 1
	handOffDial
	handOffAccept
)

// tailcatStartBound bounds the fetch of the relay map and the pick of
// the region at a server start.
const tailcatStartBound = 30 * time.Second

// tunnelCloseLinger bounds the wait of a tunnel record for the close
// of the far end. The wait starts when the host program closes its end
// first. The
// library waits as long for the acknowledgement of its own close
// (closeProxyConn).
const tunnelCloseLinger = 5 * time.Second

// callGate counts the running calls of one handle, and it marks the
// close of the handle.
//
// A call enters the gate before it uses the handle, and it leaves the
// gate at its end. The close marks the gate first. The gate then
// refuses each new call, and the call answers EBADF. The close ends
// each blocked call, and it waits for the calls that still run. The
// close removes the secrets of the handle last. A late log line of a
// running call therefore still passes the scrub.
//
// The mutex covers each field.
type callGate struct {
	mu      sync.Mutex
	idle    sync.Cond
	calls   int
	closing bool
}

// enter counts one call. It returns false for a handle in close.
func (g *callGate) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing {
		return false
	}
	g.calls++
	return true
}

// leave ends one call that enter counted.
func (g *callGate) leave() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls--
	if g.calls == 0 {
		g.idle.Broadcast()
	}
}

// shut marks the close of the handle. It returns false when another
// close marked it first.
func (g *callGate) shut() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing {
		return false
	}
	g.closing = true
	return true
}

// wait waits until no call of the handle runs.
func (g *callGate) wait() {
	// The test build counts the closes inside this wait.
	noteCloseWait(1)
	defer noteCloseWait(-1)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.idle.L == nil {
		g.idle.L = &g.mu
	}
	for g.calls > 0 {
		g.idle.Wait()
	}
}

// running gives the count of the calls that run now.
func (g *callGate) running() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

// tailcatServer is one tunnel server, its listener, and its log route.
type tailcatServer struct {
	srv   *tailcat.Server
	route *logRoute
	gate  callGate
	// secrets holds the key, the pre-shared key, and the token of the
	// server. The log bridge drops a line that holds one of them.
	secrets [][]byte
	// relayMap is the relay map that the start fetched. A start with a
	// region of the caller fetches no map, and the field stays nil. The
	// map does not change while the server runs.
	relayMap *tailcfg.DERPMap

	mu sync.Mutex
	// allow holds the public client keys of the peers. The scrub list
	// of the log bridge holds each key while the list holds it.
	allow map[key.NodePublic]bool
	// conns holds the record ids of the connections that the accept
	// gave, by the key of the client. A drop of the client closes them.
	conns map[key.NodePublic][]uint64
	ln    net.Listener
	// lnShut is true after the close ended the listener. A listen call
	// that runs beside the close then opens no listener.
	lnShut bool
}

// allows reports whether the allow list of the server holds k.
func (s *tailcatServer) allows(k key.NodePublic) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allow[k]
}

// keepConn adds the record id of one accepted connection of the client
// k. It removes the ids of the connections that ended. The list
// therefore holds the open connections only.
//
// The add runs under the lock of the allow list. keepConn refuses a
// key that the list does not hold, and it then returns false. The
// caller closes that connection. A drop of the key reads the list of
// connections under the same lock. So the connection is in the list
// before the drop reads it, or the call refuses it.
//
// The lock order is the mutex of the server, then the mutex of the
// connection table.
func (s *tailcatServer) keepConn(k key.NodePublic, id uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.allow[k] {
		return false
	}
	if s.conns == nil {
		s.conns = map[key.NodePublic][]uint64{}
	}
	live := s.conns[k][:0]
	trackedConns.mu.Lock()
	for _, old := range s.conns[k] {
		if trackedConns.m[old] != nil {
			live = append(live, old)
		}
	}
	trackedConns.mu.Unlock()
	s.conns[k] = append(live, id)
	return true
}

// openConns gives the count of the accepted connections of the client
// k whose record did not end yet.
func (s *tailcatServer) openConns(k key.NodePublic) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return liveRecords(s.conns[k])
}

// liveRecords gives the count of the ids of ids whose record is still
// in the connection table.
func liveRecords(ids []uint64) int {
	trackedConns.mu.Lock()
	defer trackedConns.mu.Unlock()
	n := 0
	for _, id := range ids {
		if trackedConns.m[id] != nil {
			n++
		}
	}
	return n
}

// closeConns ends each accepted connection of the client k.
//
// The end of a record closes its Go end and its tunnel connection. The
// host program then reads the end of file on its own end, and a write
// of it fails.
func (s *tailcatServer) closeConns(k key.NodePublic) {
	s.mu.Lock()
	ids := s.conns[k]
	delete(s.conns, k)
	s.mu.Unlock()
	for _, id := range ids {
		trackedConns.mu.Lock()
		c := trackedConns.m[id]
		trackedConns.mu.Unlock()
		if c != nil {
			c.cleanup()
		}
	}
}

// tailcatClient is one tunnel client, the secrets of its token, and
// the connections of its dials.
type tailcatClient struct {
	c       *tailcat.Client
	gate    callGate
	secrets [][]byte
	// ctx ends when the close of the client starts. A dial or a path
	// call that runs beside the close then ends.
	ctx    context.Context
	cancel context.CancelFunc

	mu sync.Mutex
	// shut is true after the close took the connections. A dial that
	// ends later gives its connection back.
	shut bool
	// conns holds the record ids of the connections of the dials. The
	// close of the client ends them.
	conns []uint64
}

// keepConn adds the record id of one dialed connection. It removes the
// ids of the connections that ended. It returns false for a client in
// close, and the caller then closes the connection.
//
// The lock order is the mutex of the client, then the mutex of the
// connection table.
func (c *tailcatClient) keepConn(id uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.shut {
		return false
	}
	live := c.conns[:0]
	trackedConns.mu.Lock()
	for _, old := range c.conns {
		if trackedConns.m[old] != nil {
			live = append(live, old)
		}
	}
	trackedConns.mu.Unlock()
	c.conns = append(live, id)
	return true
}

// openConns gives the count of the connections of the dials of the
// client whose record did not end yet.
func (c *tailcatClient) openConns() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return liveRecords(c.conns)
}

// closeConns marks the client shut, and it ends each connection of its
// dials. The host program then reads the end of file on each of its
// ends.
func (c *tailcatClient) closeConns() {
	c.mu.Lock()
	c.shut = true
	ids := c.conns
	c.conns = nil
	c.mu.Unlock()
	for _, id := range ids {
		trackedConns.mu.Lock()
		conn := trackedConns.m[id]
		trackedConns.mu.Unlock()
		if conn != nil {
			conn.cleanup()
		}
	}
}

// tailcatTable holds the servers and the clients of the tunnel, by
// handle. A handle is a positive number that the table never gives
// twice.
var tailcatTable struct {
	mu      sync.Mutex
	next    C.int
	servers map[C.int]*tailcatServer
	clients map[C.int]*tailcatClient
}

// newTailcatHandle gives the next handle. The caller holds the mutex.
//
// The call refuses a handle after the largest number of the type. A
// handle thus never wraps to a negative number or to a number in use.
func newTailcatHandle() (C.int, error) {
	if tailcatTable.next >= math.MaxInt32 {
		return 0, errors.New("looptier: no free handle is left")
	}
	tailcatTable.next++
	return tailcatTable.next, nil
}

// tailcatServerOf gives the server of a handle, or nil.
//
// The caller gets no call of the gate. A call that uses the server
// takes enterServer instead.
func tailcatServerOf(h C.int) *tailcatServer {
	tailcatTable.mu.Lock()
	defer tailcatTable.mu.Unlock()
	return tailcatTable.servers[h]
}

// enterServer gives the server of a handle and counts one call in its
// gate. It gives nil for an unknown handle and for a server in close.
// The caller leaves the gate at the end of its call.
func enterServer(h C.int) *tailcatServer {
	s := tailcatServerOf(h)
	if s == nil || !s.gate.enter() {
		return nil
	}
	// The test build can hold the call here, inside the gate.
	holdTunnelCall(h)
	return s
}

// enterClient gives the client of a handle and counts one call in its
// gate. It gives nil for an unknown handle and for a client in close.
// The caller leaves the gate at the end of its call.
func enterClient(h C.int) *tailcatClient {
	tailcatTable.mu.Lock()
	c := tailcatTable.clients[h]
	tailcatTable.mu.Unlock()
	if c == nil || !c.gate.enter() {
		return nil
	}
	holdTunnelCall(h)
	return c
}

// init sends the standard Go logger to the log bridge.
//
// The library writes its address lines through the standard logger
// when the variable TS_DEBUG_ADDR is set. Those lines hold the
// pre-shared key. The logger also takes the lines of a library value
// without its own logger.
func init() {
	log.SetOutput(tunnelStdLog{})
}

// tunnelStdLog is the output of the standard Go logger.
//
// Each line passes the bridge. A kept line goes to the log route of
// each live tunnel server. With no live server, it goes to the error
// output of the process, as before.
type tunnelStdLog struct{}

// Write takes the text of one or more lines.
func (tunnelStdLog) Write(p []byte) (int, error) {
	for _, text := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		line, ok := keptLogLine(text)
		if !ok {
			continue
		}
		tailcatTable.mu.Lock()
		routes := make([]*logRoute, 0, len(tailcatTable.servers))
		for _, s := range tailcatTable.servers {
			if s.route != nil {
				routes = append(routes, s.route)
			}
		}
		tailcatTable.mu.Unlock()
		if len(routes) == 0 {
			io.WriteString(os.Stderr, line+"\n")
			continue
		}
		for _, r := range routes {
			r.write(line)
		}
	}
	return len(p), nil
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

// textOut writes text into the buffer out. It gives 0, or ERANGE for a
// buffer that is too short.
func textOut(out *C.char, outLen C.int, text string) C.int {
	if !writeCText(out, outLen, text) {
		return C.ERANGE
	}
	return 0
}

// jsonOut writes the JSON text of v into the buffer out. It gives 0,
// ERANGE for a buffer that is too short, or -1 with the error text.
func jsonOut(out *C.char, outLen C.int, v any, errOut *C.char, errLen C.int) C.int {
	text, err := json.Marshal(v)
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	return textOut(out, outLen, string(text))
}

// recoverTailcat turns a panic of one call into the error code -1.
//
// A call defers it with a pointer to its own result.
func recoverTailcat(rc *C.int, errOut *C.char, errLen C.int) {
	if r := recover(); r != nil {
		*rc = failTailcat(errOut, errLen, fmt.Errorf("looptier: panic in the tunnel: %v", r))
	}
}

// parseNodeKey reads the text of a private node key. A nil text gives
// a new key.
func parseNodeKey(text *C.char) (key.NodePrivate, error) {
	if text == nil {
		return key.NewNode(), nil
	}
	var k key.NodePrivate
	if err := k.UnmarshalText([]byte(C.GoString(text))); err != nil {
		return key.NodePrivate{}, errors.New("looptier: the node key is not valid")
	}
	return k, nil
}

// parsePresharedKey reads the text of a pre-shared key. A nil text
// gives a new key. A zero key is not valid.
func parsePresharedKey(text *C.char) (tailcat.PresharedKey, error) {
	if text == nil {
		return tailcat.NewPresharedKey(), nil
	}
	var p tailcat.PresharedKey
	if err := p.UnmarshalText([]byte(C.GoString(text))); err != nil || p.IsZero() {
		return tailcat.PresharedKey{}, errors.New("looptier: the pre-shared key is not valid")
	}
	return p, nil
}

// TailcatPresharedKeyCheck checks the text of a pre-shared key with the
// parse of the server start.
//
// The caller owns the text. The call copies it, and it keeps no pointer
// of the caller. The caller clears the buffer of the key when it no
// longer needs it.
//
// It returns 0 for a valid key, and -1 for a key text that is not valid.
//
//export TailcatPresharedKeyCheck
func TailcatPresharedKeyCheck(pskText *C.char, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	if pskText == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no pre-shared key"))
	}
	if _, err := parsePresharedKey(pskText); err != nil {
		return failTailcat(errOut, errLen, err)
	}
	return 0
}

// TailcatNewKeys makes one private node key and one pre-shared key.
//
// The text of the node key goes into keyOut, and the text of the
// pre-shared key into pskOut. A client key needs the node key only.
//
// The caller owns each buffer. The caller clears the buffers of the
// keys when it no longer needs them.
//
// It returns 0 on success, and ERANGE when a buffer is too short.
//
//export TailcatNewKeys
func TailcatNewKeys(keyOut *C.char, keyLen C.int, pskOut *C.char, pskLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	nodeText, err := key.NewNode().MarshalText()
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	pskText, err := tailcat.NewPresharedKey().MarshalText()
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	if rc := textOut(keyOut, keyLen, string(nodeText)); rc != 0 {
		return rc
	}
	return textOut(pskOut, pskLen, string(pskText))
}

// TailcatKeyPublic gives the public key of a private node key.
//
// An allow list and a path offer name a client by its public key. The
// text of the public key goes into pubOut.
//
// The caller owns each buffer. The call copies the private key, and it
// keeps no pointer of the caller. The caller clears the buffer of the
// private key when it no longer needs it.
//
// It returns 0 on success, and ERANGE when the buffer is too short. It
// returns -1 for a key text that is not valid.
//
//export TailcatKeyPublic
func TailcatKeyPublic(privText *C.char, pubOut *C.char, pubLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	if privText == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no node key"))
	}
	k, err := parseNodeKey(privText)
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	return textOut(pubOut, pubLen, k.Public().String())
}

// TailcatServerStart starts one tunnel server.
//
// nodeKey and psk are the texts of the keys of the server. A nil text
// makes a new key. region is the JSON text of one relay region. The
// server then fetches no relay map. A nil region takes the region
// regionID of the public relay map. A regionID of zero picks the
// nearest region. mapURL replaces the address of the public relay map;
// a nil text keeps the default address. logFd is the write end of the
// log route of the server, or a number below zero for no log. The Go
// runtime owns the descriptor after the call, also after a failure.
//
// The allow list of a new server is empty, so it admits no client.
//
// The number of the region of the server goes into regionOut. The
// token does not carry that number, so the caller saves it for the
// next start.
//
// The caller owns each text and each buffer. The call copies each
// input text, and it keeps no pointer of the caller. The caller
// clears the buffers of the keys when it no longer needs them.
//
// It returns the handle of the server, a positive number. It returns
// -2 when the fetch of the relay map failed, and -1 for another
// failure. Both carry the error text in errOut. A failed call leaves
// no server, no secret in the scrub list, and no open log route.
//
//export TailcatServerStart
func TailcatServerStart(nodeKey, psk, region *C.char, regionID C.int, mapURL *C.char, logFd C.int, regionOut *C.int, errOut *C.char, errLen C.int) (rc C.int) {
	route := newLogRoute(logFd)
	defer recoverTailcat(&rc, errOut, errLen)
	// The roll-back frees what the call made, on each error path and
	// after a panic. It runs before the recover, so the recover also
	// covers a panic of the roll-back. The hand-off to the table sets
	// started.
	started := false
	var srv *tailcat.Server
	running := false
	var registered [][]byte
	defer func() {
		if started {
			return
		}
		if running {
			srv.Close()
		}
		removeLogSecrets(registered...)
		route.close()
	}()
	if regionOut == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no out value for the region"))
	}
	k, err := parseNodeKey(nodeKey)
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	p, err := parsePresharedKey(psk)
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	ts := &tailcatServer{route: route, allow: map[key.NodePublic]bool{}}
	srv = &tailcat.Server{Key: k, PresharedKey: p, Logf: logger.WithPrefix(route.logf, "tunnel server: "), AllowClient: ts.allows}
	raw := k.Raw32()
	ts.secrets = [][]byte{raw[:], p[:]}
	if region != nil {
		var reg tailcfg.DERPRegion
		if err := json.Unmarshal([]byte(C.GoString(region)), &reg); err != nil {
			return failTailcat(errOut, errLen, fmt.Errorf("looptier: the relay region: %w", err))
		}
		srv.Region = &reg
	}
	ctx, cancel := context.WithTimeout(context.Background(), tailcatStartBound)
	defer cancel()
	if srv.Region == nil {
		// The fetch runs here, so its failure keeps its own code. The
		// pick of the region then reads the fetched map, and the
		// server starts on the picked region.
		opts := []any{tailcat.ExpandForServer}
		if mapURL != nil {
			opts = append(opts, tailcat.DERPMapURL(C.GoString(mapURL)))
		}
		dm, err := tailcat.FetchDERPMap(ctx, opts...)
		if err != nil {
			writeCText(errOut, errLen, err.Error())
			return tailcatMapFailed
		}
		ts.relayMap = dm
		ci := &tailcat.ConnInfo{RegionID: tailcfg.DERPRegionID(regionID)}
		if regionID == 0 {
			ci.RegionID = -1
		}
		if err := ci.Expand(ctx, dm, tailcat.ExpandForServer); err != nil {
			return failTailcat(errOut, errLen, err)
		}
		srv.Region = ci.Region[0]
	}
	addLogSecrets(ts.secrets...)
	registered = append(registered, ts.secrets...)
	if err := srv.StartContext(ctx); err != nil {
		return failTailcat(errOut, errLen, err)
	}
	running = true
	token := []byte(srv.TailcatAddr())
	addLogSecrets(token)
	registered = append(registered, token)
	ts.secrets = append(ts.secrets, token)
	ts.srv = srv
	// The test build can fail the call here, after each resource of the
	// call exists.
	tunnelHandOff(handOffStart)
	*regionOut = C.int(srv.Region.RegionID)
	tailcatTable.mu.Lock()
	defer tailcatTable.mu.Unlock()
	if tailcatTable.servers == nil {
		tailcatTable.servers = map[C.int]*tailcatServer{}
	}
	h, err := newTailcatHandle()
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	tailcatTable.servers[h] = ts
	started = true
	return h
}

// TailcatServerToken gives the token of a server.
//
// The caller owns the buffer. The caller clears the buffer of the
// token when it no longer needs it.
//
// It returns 0 on success, EBADF for an unknown handle, and ERANGE
// when the buffer is too short.
//
//export TailcatServerToken
func TailcatServerToken(h C.int, out *C.char, outLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	s := enterServer(h)
	if s == nil {
		return C.EBADF
	}
	defer s.gate.leave()
	return textOut(out, outLen, string(s.srv.TailcatAddr()))
}

// tailcatServerRelays is the answer of TailcatServerRelays.
type tailcatServerRelays struct {
	Map     bool               `json:"map"`
	Relays  []tailcatRelay     `json:"relays"`
	Regions []tailcatMapRegion `json:"regions"`
}

// tailcatMapRegion is one region of the relay map of a server: its
// number, its code, and its relay nodes.
type tailcatMapRegion struct {
	ID     int            `json:"id"`
	Code   string         `json:"code"`
	Relays []tailcatRelay `json:"relays"`
}

// TailcatServerRelays gives each relay node of the relay map of a
// server, as JSON.
//
// The map is the one that the start of the server fetched. The answer
// holds each node of each region of the map, in the order of the region
// numbers. Each node gives the fields of TailcatTokenInfo. The answer
// also gives each region of the map with its number, its code, and its
// nodes. A server that started on a region of the caller has no map. Its
// answer has the flag map false, no node, and no region.
//
// It returns 0 on success, EBADF for an unknown handle, and ERANGE
// when the buffer is too short.
//
//export TailcatServerRelays
func TailcatServerRelays(h C.int, out *C.char, outLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	s := enterServer(h)
	if s == nil {
		return C.EBADF
	}
	defer s.gate.leave()
	answer := tailcatServerRelays{Relays: []tailcatRelay{}, Regions: []tailcatMapRegion{}}
	if s.relayMap != nil {
		answer.Map = true
		ids := make([]int, 0, len(s.relayMap.Regions))
		for id := range s.relayMap.Regions {
			ids = append(ids, int(id))
		}
		sort.Ints(ids)
		for _, id := range ids {
			r := s.relayMap.Regions[tailcfg.DERPRegionID(id)]
			if r == nil {
				continue
			}
			region := tailcatMapRegion{ID: id, Code: r.RegionCode, Relays: []tailcatRelay{}}
			for _, n := range r.Nodes {
				if n != nil {
					answer.Relays = append(answer.Relays, relayOf(n))
					region.Relays = append(region.Relays, relayOf(n))
				}
			}
			answer.Regions = append(answer.Regions, region)
		}
	}
	return jsonOut(out, outLen, answer, errOut, errLen)
}

// TailcatServerAddr gives the tunnel address of a server.
//
// It returns 0 on success, EBADF for an unknown handle, and ERANGE
// when the buffer is too short.
//
//export TailcatServerAddr
func TailcatServerAddr(h C.int, out *C.char, outLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	s := enterServer(h)
	if s == nil {
		return C.EBADF
	}
	defer s.gate.leave()
	return textOut(out, outLen, s.srv.Addr().String())
}

// TailcatServerAllow replaces the allow list of a server.
//
// keys is a JSON array of the texts of public node keys. The list
// decides the admission of a client that is not connected. A client
// that is connected stays: TailcatServerDrop ends it.
//
// The call adds each key of the new list to the scrub list of the log
// bridge. It removes each key of the old list. The scrub list counts
// the owners of a key, so a key in both lists stays. The close of the
// server removes the keys of the last list. The scrub drops each line
// with a node key in its text form, with or without a list. The order of
// the add and the remove therefore does not decide the protection of
// that form. The list covers the other forms of a key.
//
// It returns 0 on success, EBADF for an unknown handle, and -1 for a
// list that is not valid. A list that is not valid changes nothing.
//
//export TailcatServerAllow
func TailcatServerAllow(h C.int, keys *C.char, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	s := enterServer(h)
	if s == nil {
		return C.EBADF
	}
	defer s.gate.leave()
	// The test build records the order of the allow and drop calls.
	noteTunnelCall('a')
	if keys == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no allow list"))
	}
	var texts []string
	if err := json.Unmarshal([]byte(C.GoString(keys)), &texts); err != nil {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: the allow list: %w", err))
	}
	allow := make(map[key.NodePublic]bool, len(texts))
	for _, text := range texts {
		var k key.NodePublic
		if err := k.UnmarshalText([]byte(text)); err != nil {
			return failTailcat(errOut, errLen, fmt.Errorf("looptier: the allow list: %w", err))
		}
		allow[k] = true
	}
	addLogSecrets(allowSecrets(allow)...)
	s.mu.Lock()
	old := s.allow
	s.allow = allow
	s.mu.Unlock()
	removeLogSecrets(allowSecrets(old)...)
	return 0
}

// allowSecrets gives the raw bytes of each key of an allow list.
func allowSecrets(allow map[key.NodePublic]bool) [][]byte {
	secrets := make([][]byte, 0, len(allow))
	for k := range allow {
		raw := k.Raw32()
		secrets = append(secrets, raw[:])
	}
	return secrets
}

// TailcatServerDrop ends the tunnel of one client of a server.
//
// pub is the text of the public key of the client. droppedOut gets 1
// when the client was connected, and 0 when it was not.
//
// The call also closes each connection of the client that an accept of
// the server gave. The library ends no open connection of a dropped
// client by itself. Over a direct path, the bytes of such a connection
// still pass after the drop. The host program reads the end of file on
// its end of each closed connection.
//
// The caller first removes the key from the allow list with
// TailcatServerAllow, and then it calls the drop. The client then
// cannot connect again. An accept of the key that runs beside the drop
// refuses its connection.
//
// It returns 0 on success, EBADF for an unknown handle, and -1 for a
// key text that is not valid.
//
//export TailcatServerDrop
func TailcatServerDrop(h C.int, pub *C.char, droppedOut *C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	s := enterServer(h)
	if s == nil {
		return C.EBADF
	}
	defer s.gate.leave()
	if pub == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no client key"))
	}
	if droppedOut == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no out value for the drop"))
	}
	var k key.NodePublic
	if err := k.UnmarshalText([]byte(C.GoString(pub))); err != nil {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: the client key: %w", err))
	}
	noteTunnelCall('d')
	// The test build can fail a drop here, before it changes anything.
	if tunnelDropFails() {
		return failTailcat(errOut, errLen, errors.New("looptier: the test hook failed the drop"))
	}
	*droppedOut = 0
	if s.srv.DisconnectClient(k) {
		*droppedOut = 1
	}
	s.closeConns(k)
	return 0
}

// TailcatServerListen opens the listener of a server on one TCP port.
//
// A server has one listener.
//
// It returns 0 on success, and EBADF for an unknown handle. It returns
// EBUSY for a server that already listens, and -1 for a failed listen.
//
//export TailcatServerListen
func TailcatServerListen(h C.int, port C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	s := enterServer(h)
	if s == nil {
		return C.EBADF
	}
	defer s.gate.leave()
	if port <= 0 || port > 65535 {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: the port %d is out of range", port))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lnShut {
		return C.EBADF
	}
	if s.ln != nil {
		return C.EBUSY
	}
	ln, err := s.srv.Listen(context.Background(), "tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	s.ln = ln
	return 0
}

// TailcatServerAccept takes one connection of the listener of a server.
//
// The call blocks until a client connects, or until the listener
// closes. The C end of the socket pair of the connection goes into
// connOut. The text of the public key of the client goes into keyOut.
//
// It returns 0 on success. It returns EBADF for an unknown handle, and
// for a server without a listener. It returns -1 for a failed accept,
// with the error text in errOut. It returns -1 for a null connOut, and
// ERANGE for a null keyOut, before it takes a connection.
//
// A keyOut buffer that is too short for the key gives ERANGE after the
// accept. The call then closes the accepted connection, so the client
// reads the end of file. A failed call leaves no descriptor.
//
// The call adds the connection to the list of its key under the lock
// of the allow list. It returns -1 for a key that the list does not
// hold at that point, and it closes the connection. A drop of the key
// therefore ends each connection that an accept gives.
//
//export TailcatServerAccept
func TailcatServerAccept(h C.int, connOut *C.int, keyOut *C.char, keyLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	if connOut == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no out value for the connection"))
	}
	if keyOut == nil {
		return C.ERANGE
	}
	s := enterServer(h)
	if s == nil {
		return C.EBADF
	}
	defer s.gate.leave()
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln == nil {
		return C.EBADF
	}
	// The roll-back frees the connection on each error path and after a
	// panic, until the descriptor goes to the caller.
	var conn net.Conn
	fd := C.int(-1)
	done := false
	defer func() {
		if done {
			return
		}
		if fd >= 0 {
			// The close of the C end ends both copy goroutines, and
			// they close the connection.
			syscall.Close(int(fd))
			*connOut = -1
		} else if conn != nil {
			conn.Close()
		}
	}()
	conn, err := ln.Accept()
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	k, ok := s.srv.PeerKey(conn.RemoteAddr())
	if !ok {
		return failTailcat(errOut, errLen, errors.New("looptier: the connection names no client"))
	}
	// The test build can hold the accept here. The key is read, and
	// the connection is not added yet.
	holdTunnelAccept()
	if !writeCText(keyOut, keyLen, k.String()) {
		return C.ERANGE
	}
	// The step closes the connection on its own failure.
	tracked := conn
	conn = nil
	id, err := trackConn(tracked, connOut, tunnelCloseLinger)
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	fd = *connOut
	tunnelHandOff(handOffAccept)
	if !s.keepConn(k, id) {
		// A drop of the key can run between the read of the key and
		// this point. The roll-back closes the connection.
		return failTailcat(errOut, errLen, errors.New("looptier: the client left the allow list"))
	}
	done = true
	return 0
}

// TailcatServerOpenConns gives the count of the open connections that
// the accept gave for the client key pub.
//
// A connection stays open after the close of its host end. It ends
// when the far end closes too, or at tunnelCloseLinger. So a count of
// 0 shows one of two facts for each connection of the key. Its close
// reached the far end, or its wait ended. The call reads the tables alone, so it
// does not wait for a call of the server that runs.
//
// It returns -1 for an unknown handle and for a key text that is not
// valid.
//
//export TailcatServerOpenConns
func TailcatServerOpenConns(h C.int, pub *C.char) (rc C.int) {
	defer recoverTailcat(&rc, nil, 0)
	s := tailcatServerOf(h)
	if s == nil || pub == nil {
		return -1
	}
	var k key.NodePublic
	if err := k.UnmarshalText([]byte(C.GoString(pub))); err != nil {
		return -1
	}
	return C.int(s.openConns(k))
}

// tailcatStatusRow is one client of TailcatServerStatus.
type tailcatStatusRow struct {
	Key       string `json:"key"`
	Addr      string `json:"addr"`
	Relay     string `json:"relay"`
	Handshake int64  `json:"handshake"`
}

// TailcatServerStatus gives one JSON row for each client of a server.
//
// A row holds the public key of the client, its current direct
// address, and its relay region. An empty address means no direct
// path. The row also holds the time of the last handshake with the
// client, in Unix seconds. A client with no handshake has 0.
//
// It returns 0 on success, EBADF for an unknown handle, and ERANGE
// when the buffer is too short.
//
//export TailcatServerStatus
func TailcatServerStatus(h C.int, out *C.char, outLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	s := enterServer(h)
	if s == nil {
		return C.EBADF
	}
	defer s.gate.leave()
	rows := []tailcatStatusRow{}
	for k, p := range s.srv.Status().Peer {
		if p == nil {
			continue
		}
		var handshake int64
		if !p.LastHandshake.IsZero() {
			handshake = p.LastHandshake.Unix()
		}
		rows = append(rows, tailcatStatusRow{
			Key:       k.String(),
			Addr:      p.CurAddr,
			Relay:     p.Relay,
			Handshake: handshake,
		})
	}
	return jsonOut(out, outLen, rows, errOut, errLen)
}

// TailcatServerClose ends a server, its listener, and its log route.
//
// The close marks the handle first. Each later call of the handle then
// returns EBADF. The close then ends the listener and the engine, so a
// blocked accept of the server returns an error. It waits for each
// call of the handle that still runs. It closes the log route. Last, it
// removes the secrets of the server and the keys of its allow list from
// the scrub list. A client that
// names the server for its log keeps no route.
//
// It returns 0, or EBADF for an unknown handle and for a handle that
// another close took first.
//
//export TailcatServerClose
func TailcatServerClose(h C.int) (rc C.int) {
	defer recoverTailcat(&rc, nil, 0)
	s := tailcatServerOf(h)
	if s == nil || !s.gate.shut() {
		return C.EBADF
	}
	s.mu.Lock()
	s.lnShut = true
	if s.ln != nil {
		s.ln.Close()
	}
	s.mu.Unlock()
	s.srv.Close()
	s.gate.wait()
	s.route.close()
	tailcatTable.mu.Lock()
	delete(tailcatTable.servers, h)
	tailcatTable.mu.Unlock()
	s.mu.Lock()
	allow := s.allow
	s.allow = map[key.NodePublic]bool{}
	s.mu.Unlock()
	removeLogSecrets(allowSecrets(allow)...)
	removeLogSecrets(s.secrets...)
	return 0
}

// TailcatClientNew makes one tunnel client for a token.
//
// nodeKey is the text of the private key of the client. A nil text
// makes a new key. The log lines of the client go to the route of the
// server logServer. A handle that names no server discards them. The
// handle of the client goes into clientOut.
//
// The call starts no engine and reaches no network. The first dial of
// the client starts its engine and asks the server to admit it. The
// client then lives until TailcatClientClose. Each dial of the client
// is one TailcatClientDial call, and many dials can run at one time.
// The server knows one tunnel for each client key. Therefore the
// caller keeps one client for each key and each token.
//
// The call adds the token and its pre-shared key to the scrub list of
// the log bridge. It also adds the client key and its public key. The
// close of the client removes them. The network map of the client holds
// the public key, and the client logs that map.
//
// The caller owns each text and each buffer. The call copies the token
// and the key, and it keeps no pointer of the caller. The caller
// clears the buffers of the token and the key when it no longer needs
// them.
//
// It returns 0 on success. It returns -1 for a null clientOut, a bad
// key text, and a bad token. The error text then goes to errOut. A failed call leaves no client and no
// secret in the scrub list.
//
//export TailcatClientNew
func TailcatClientNew(token, nodeKey *C.char, logServer C.int, clientOut *C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	if clientOut == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no out value for the client"))
	}
	if token == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no token"))
	}
	k, err := parseNodeKey(nodeKey)
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	addr := tailcat.Addr(C.GoString(token))
	info, err := tailcat.ParseAddr(addr)
	if err != nil {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: the token: %w", err))
	}
	raw := k.Raw32()
	pub := k.Public().Raw32()
	secrets := [][]byte{raw[:], pub[:], []byte(addr)}
	if !info.PresharedKey.IsZero() {
		secrets = append(secrets, info.PresharedKey[:])
	}
	addLogSecrets(secrets...)
	// The roll-back removes the secrets on a panic. It stops when the
	// client goes to the table.
	done := false
	defer func() {
		if !done {
			removeLogSecrets(secrets...)
		}
	}()
	var route *logRoute
	if s := tailcatServerOf(logServer); s != nil {
		route = s.route
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &tailcatClient{
		c:       &tailcat.Client{Server: addr, Key: k, Logf: logger.WithPrefix(route.logf, "tunnel client: ")},
		secrets: secrets,
		ctx:     ctx,
		cancel:  cancel,
	}
	tailcatTable.mu.Lock()
	defer tailcatTable.mu.Unlock()
	if tailcatTable.clients == nil {
		tailcatTable.clients = map[C.int]*tailcatClient{}
	}
	h, err := newTailcatHandle()
	if err != nil {
		cancel()
		return failTailcat(errOut, errLen, err)
	}
	tailcatTable.clients[h] = c
	*clientOut = h
	done = true
	return 0
}

// TailcatClientDial dials one port of the server of a client.
//
// The dial gives up after timeoutMs milliseconds. The close of the
// client ends the dial at once. The C end of the socket pair of the
// connection goes into connOut. The connection belongs to the client:
// the close of the client ends it.
//
// It returns 0 on success, and EBADF for an unknown handle and for a
// client in close. It returns -1 for a failed dial, with the error
// text in errOut. It returns -1 before the dial for a null connOut,
// a bad port, and a bound of zero or less. A failed call
// leaves no descriptor.
//
//export TailcatClientDial
func TailcatClientDial(h C.int, port, timeoutMs C.int, connOut *C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	// The test build can hold a dial that passed. The hold stands after
	// the dial left the gate of its client, and before the dial returns.
	passed := false
	defer func() {
		if passed {
			holdTunnelDial()
		}
	}()
	if connOut == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no out value for the connection"))
	}
	if port <= 0 || port > 65535 {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: the port %d is out of range", port))
	}
	if timeoutMs <= 0 {
		return failTailcat(errOut, errLen, errors.New("looptier: a dial needs a bound"))
	}
	c := enterClient(h)
	if c == nil {
		return C.EBADF
	}
	defer c.gate.leave()
	// The roll-back closes the connection on each error path and after
	// a panic, until the descriptor goes to the caller.
	fd := C.int(-1)
	defer func() {
		if passed || fd < 0 {
			return
		}
		// The close of the C end ends both copy goroutines, and they
		// close the connection.
		syscall.Close(int(fd))
		*connOut = -1
	}()
	ctx, cancel := context.WithTimeout(c.ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	conn, err := c.c.DialTCPPort(ctx, uint16(port))
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	id, err := trackConn(conn, connOut, tunnelCloseLinger)
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	fd = *connOut
	tunnelHandOff(handOffDial)
	if !c.keepConn(id) {
		// The close of the client started beside the dial.
		return C.EBADF
	}
	passed = true
	return 0
}

// TailcatClientOpenConns gives the count of the open connections of
// the dials of a client. A connection stays open after the close of
// its host end, as TailcatServerOpenConns tells.
//
// It returns -1 for an unknown handle.
//
//export TailcatClientOpenConns
func TailcatClientOpenConns(h C.int) (rc C.int) {
	defer recoverTailcat(&rc, nil, 0)
	tailcatTable.mu.Lock()
	c := tailcatTable.clients[h]
	tailcatTable.mu.Unlock()
	if c == nil {
		return -1
	}
	return C.int(c.openConns())
}

// tailcatPath is the answer of TailcatClientPath.
type tailcatPath struct {
	Endpoint  string  `json:"endpoint"`
	Relay     string  `json:"relay"`
	LatencyMs float64 `json:"latency_ms"`
}

// TailcatClientPath pings the server of a live client, and gives the
// path of the answer as JSON.
//
// The endpoint is the direct address of the server, or empty when the
// answer came through the relay. The relay is the code of the relay
// region of such an answer. The ping gives up after timeoutMs
// milliseconds.
//
// It returns 0 on success, and EBADF for an unknown handle. It returns
// ERANGE when the buffer is too short, and -1 for a failed ping.
//
//export TailcatClientPath
func TailcatClientPath(h C.int, timeoutMs C.int, out *C.char, outLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	c := enterClient(h)
	if c == nil {
		return C.EBADF
	}
	defer c.gate.leave()
	if timeoutMs <= 0 {
		return failTailcat(errOut, errLen, errors.New("looptier: a ping needs a bound"))
	}
	ctx, cancel := context.WithTimeout(c.ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	res, err := c.c.DiscoPing(ctx)
	if err != nil {
		return failTailcat(errOut, errLen, err)
	}
	path := tailcatPath{Endpoint: res.Endpoint, LatencyMs: res.LatencySeconds * 1000}
	if path.Endpoint == "" {
		path.Relay = res.DERPRegionCode
	}
	return jsonOut(out, outLen, path, errOut, errLen)
}

// TailcatClientClose ends a client and each connection of it.
//
// The close marks the handle first. Each later call of the handle then
// returns EBADF. The close ends a dial and a path call that run. It
// ends each connection of the dials of the client, and the engine of
// the client. It waits for each call of the handle that still runs.
// It then ends the engine again. A first dial that ran beside the
// close can start the engine after the first end. It removes the secrets of
// the token from the scrub last.
//
// It returns 0, or EBADF for an unknown handle and for a handle that
// another close took first.
//
//export TailcatClientClose
func TailcatClientClose(h C.int) (rc C.int) {
	defer recoverTailcat(&rc, nil, 0)
	tailcatTable.mu.Lock()
	c := tailcatTable.clients[h]
	tailcatTable.mu.Unlock()
	if c == nil || !c.gate.shut() {
		return C.EBADF
	}
	c.cancel()
	c.closeConns()
	c.c.Close()
	c.gate.wait()
	// A first dial that entered the gate before the mark can start the
	// engine after the close above. That close then found no engine.
	// No call runs after the wait, so this close ends that engine.
	c.c.Close()
	tailcatTable.mu.Lock()
	delete(tailcatTable.clients, h)
	tailcatTable.mu.Unlock()
	removeLogSecrets(c.secrets...)
	return 0
}

// tailcatRelay is one relay server of a token.
type tailcatRelay struct {
	Host     string `json:"host"`
	IPv4     string `json:"ipv4"`
	IPv6     string `json:"ipv6"`
	Port     int    `json:"port"`
	STUNPort int    `json:"stun_port"`
	CertName string `json:"cert_name"`
}

// relayOf gives the fields of one relay node. A relay port of zero
// reads 443.
func relayOf(n *tailcfg.DERPNode) tailcatRelay {
	port := n.DERPPort
	if port == 0 {
		port = 443
	}
	return tailcatRelay{
		Host: n.HostName, IPv4: n.IPv4, IPv6: n.IPv6, Port: port, STUNPort: n.STUNPort,
		CertName: n.CertName,
	}
}

// tailcatTokenInfo is the answer of TailcatTokenInfo.
type tailcatTokenInfo struct {
	NodeKey          string         `json:"node_key"`
	Address          string         `json:"address"`
	RegionID         int64          `json:"region_id"`
	Relays           []tailcatRelay `json:"relays"`
	InsecureForTests bool           `json:"insecure_for_tests"`
}

// TailcatTokenInfo reads a token, and gives its public facts as JSON.
//
// The facts are the public node key of the server and its tunnel
// address. They also hold the region number of the public relay map.
// A token that embeds
// its relay nodes has the region number 0. The facts also give each
// relay node with its addresses, its ports, and the name of its
// certificate. A relay port of zero reads 443. The flag
// insecure_for_tests is true when a relay node of the token skips the
// check of its certificate. The answer holds no pre-shared key.
//
// The caller owns each buffer. The call copies the token, and it keeps
// no pointer of the caller. The caller clears the buffer of the token
// when it no longer needs it.
//
// It returns 0 on success, and ERANGE when the buffer is too short. It
// returns -1 for a token that is not valid.
//
//export TailcatTokenInfo
func TailcatTokenInfo(token *C.char, out *C.char, outLen C.int, errOut *C.char, errLen C.int) (rc C.int) {
	defer recoverTailcat(&rc, errOut, errLen)
	if token == nil {
		return failTailcat(errOut, errLen, errors.New("looptier: no token"))
	}
	ci, err := tailcat.ParseAddr(tailcat.Addr(C.GoString(token)))
	if err != nil {
		return failTailcat(errOut, errLen, fmt.Errorf("looptier: the token: %w", err))
	}
	info := tailcatTokenInfo{
		NodeKey:  ci.ServerPublic.NodePublic.String(),
		Address:  tunnelAddrOf(ci.ServerPublic.NodePublic).String(),
		RegionID: ci.RegionID.Int64(),
		Relays:   []tailcatRelay{},
	}
	for _, r := range ci.Region {
		if r == nil {
			continue
		}
		for _, n := range r.Nodes {
			if n == nil {
				continue
			}
			info.Relays = append(info.Relays, relayOf(n))
			if n.InsecureForTests {
				info.InsecureForTests = true
			}
		}
	}
	return jsonOut(out, outLen, info, errOut, errLen)
}

// tunnelAddrOf gives the tunnel address of a public node key.
//
// The address is the prefix fd7a:115c:a1e0::/48 with the first 10
// bytes of the key. The library holds the same rule in tcAddrForKey of
// tailcat.go, and it keeps that function to itself.
func tunnelAddrOf(k key.NodePublic) netip.Addr {
	var a [16]byte
	copy(a[:6], []byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0})
	r := k.Raw32()
	copy(a[6:], r[:10])
	return netip.AddrFrom16(a)
}
