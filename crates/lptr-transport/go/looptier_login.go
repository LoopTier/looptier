// SPDX-License-Identifier: Apache-2.0
//
// Parts of this file follow tailscale.go of libtailscale.
// Copyright (c) Tailscale Inc & AUTHORS. License: BSD-3-Clause.
// The file THIRD-PARTY.md holds the license text.

// An overlay file for the libtailscale c-archive. It holds the start
// without the tailnet wait of an embedded node. It also holds the
// login, the logout, and the prefs edit of the node.
//
// The upstream binding exports no login, no logout, and no prefs call.
// The upstream up call waits until the node runs. A node that needs a
// login therefore holds that call to its deadline. The exports of this
// file fill the gap. Each one drives the in-memory local API client of
// the node. The status call of the upstream binding uses that client.
// No loopback listener and no credential leave the process.
//
// Every call but the start carries a bound in milliseconds. The call
// ends at that bound with the context error of the client. The start
// has no bound: TsnetStartTracked states the limit.
//
// Each export answers 0 on success, EBADF for an unknown node, and -1
// for another error. The caller reads the text of the error with
// tsnet_errmsg.
package main

//#include "errno.h"
import "C"

import (
	"context"
	"encoding/json"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
)

// defaultCallBound is the bound of a call whose caller gave none.
const defaultCallBound = 10 * time.Second

// callBound turns the bound of a caller into a duration.
//
// A bound of zero or less takes defaultCallBound, so no call waits
// without an end.
func callBound(ms C.int) time.Duration {
	if ms <= 0 {
		return defaultCallBound
	}
	return time.Duration(ms) * time.Millisecond
}

// localClientOf returns the server and the local client of the node of
// sd.
//
// The rc answer is 0 on success. It is EBADF for an unknown node, and
// the code of the recorded error when the client is not available.
func localClientOf(sd C.int) (*server, *local.Client, C.int) {
	s := getServer(sd)
	if s == nil {
		return nil, nil, C.EBADF
	}
	lc, err := s.s.LocalClient()
	if err != nil {
		return s, nil, s.recErr(err)
	}
	return s, lc, 0
}

// TsnetStartTracked starts the server of sd and returns without the
// wait for the tailnet.
//
// A node without a key then asks the control server for a login URL.
// The status of the node carries that URL. A node with a stored state
// joins as it does in the up call. The function keeps the lifecycle
// rules of TsnetUpTracked. These are the start mark and the abandoned
// start. The close that a start in flight holds back is the third.
//
// It returns 0 on success and EBADF for an unknown server. It returns
// ECANCELED for a start that the host program gave up, and -1 for
// another error.
//
// Limit: the start has no bound. Server.Start takes no context
// (tsnet.go, Start), so nothing can end it from outside. A close that
// the host program asks for during the start waits for the end of the
// start. A start that never returns therefore keeps one thread of the
// host program and its node until the process exits. The host program
// bounds its own wait and gives the node up at that bound. The node
// closes when the start returns.
//
//export TsnetStartTracked
func TsnetStartTracked(sd C.int) C.int {
	s := getServer(sd)
	if s == nil {
		return C.EBADF
	}
	if !beginStart(sd) {
		// The host program gave the node up before the start. The
		// close of TsnetCloseAlways did nothing, so it runs here.
		return closeAbandoned(sd, s)
	}
	// The test build holds the node in the starting phase here.
	holdStart()

	startErr := s.s.Start()
	if !finishStart(sd, startErr == nil, nil) {
		// The host program gave the node up while the start ran. The
		// close waited for this point, so it runs here.
		if startErr == nil {
			s.started = true
			return closeAbandoned(sd, s)
		}
		s.recErr(startErr)
		left, record, phase, _ := takeNodeForClose(sd)
		endPeerWatches(sd)
		closeNode(left, record, phase)
		return C.ECANCELED
	}
	if startErr != nil {
		return s.recErr(startErr)
	}
	s.started = true
	return s.recErr(nil)
}

// loginPrefs builds the prefs of a login, in the form of the start of
// a tsnet server (tsnet.go, doInit).
//
// The logout of a node deletes its login profile. The empty profile
// that follows holds no control URL and no hostname. A login that runs
// on such a profile must therefore carry both again. The node would
// else ask the default control server.
func loginPrefs(controlURL, hostname string) *ipn.Prefs {
	prefs := ipn.NewPrefs()
	prefs.Hostname = hostname
	prefs.WantRunning = true
	prefs.ControlURL = controlURL
	return prefs
}

// login runs one login of the node of sd.
//
// The steps are those of `tailscale up` (cmd/tailscale/cli/up.go). A
// start with the prefs and the key runs first in three cases. The call
// carries a key, or the profile lost its prefs to a logout. The third
// case is a browser login on a node without a login URL. The control
// client keeps the key of its start (controlclient, NewDirect). After a
// refused key, every later login of that client sends the refused key
// again. A start without a key builds a client without it.
// TsnetEndKeyLogin does the same at the end of a login with a key. An
// interactive login follows on the browser form. On the key form it
// follows only when the node holds no node key. The node then applies
// the key to a new node key without a browser.
//
// The interactive login reuses a login URL that the node holds. The URL
// must be younger than about seven days (ipnlocal, StartLoginInteractive).
func login(sd C.int, key string, controlURL, hostname string, ms C.int) C.int {
	s, lc, rc := localClientOf(sd)
	if lc == nil {
		return rc
	}
	ctx, cancel := context.WithTimeout(context.Background(), callBound(ms))
	defer cancel()
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return s.recErr(err)
	}
	current, err := lc.GetPrefs(ctx)
	if err != nil {
		return s.recErr(err)
	}
	noURL := key == "" && st.AuthURL == ""
	if key != "" || noURL || current.LoggedOut || current.ControlURL != controlURL {
		err = lc.Start(ctx, ipn.Options{
			AuthKey:     key,
			UpdatePrefs: loginPrefs(controlURL, hostname),
		})
		if err != nil {
			return s.recErr(err)
		}
	}
	if key == "" || !st.HaveNodeKey {
		if err := lc.StartLoginInteractive(ctx); err != nil {
			return s.recErr(err)
		}
	}
	return s.recErr(nil)
}

// TsnetLoginInteractive starts a login through the browser on the
// node of sd.
//
// The node asks the control server for a login URL, or it reuses a
// valid one. The status of the node then carries that URL. controlURL
// and hostname are the values of the profile of the node.
//
//export TsnetLoginInteractive
func TsnetLoginInteractive(sd C.int, controlURL, hostname *C.char, timeoutMs C.int) C.int {
	return login(sd, "", C.GoString(controlURL), C.GoString(hostname), timeoutMs)
}

// TsnetLoginWithKey logs the node of sd in with an auth key.
//
// The node applies the key without a browser. A node with a node key
// keeps it, and the control server renews it under the key. The host
// program wipes its copy of the key after the call. The Go copy of the
// key stays until the collector frees it: a Go string cannot be wiped.
//
//export TsnetLoginWithKey
func TsnetLoginWithKey(sd C.int, key, controlURL, hostname *C.char, timeoutMs C.int) C.int {
	return login(sd, C.GoString(key), C.GoString(controlURL), C.GoString(hostname), timeoutMs)
}

// TsnetEndKeyLogin ends a login with an auth key on the node of sd.
//
// The control client keeps the key of its start (controlclient,
// NewDirect). Every later register request of that client carries the
// key: a retry, a logout, and a login again. A start with no options
// builds a new control client from the stored prefs, without the key
// (ipnlocal, startLocked). A node with a node key then logs in again
// with that node key. A node without one waits for a login.
//
// The host program calls this once the login with the key ended, on a
// join and on a failure.
//
//export TsnetEndKeyLogin
func TsnetEndKeyLogin(sd C.int, timeoutMs C.int) C.int {
	s, lc, rc := localClientOf(sd)
	if lc == nil {
		return rc
	}
	ctx, cancel := context.WithTimeout(context.Background(), callBound(timeoutMs))
	defer cancel()
	return s.recErr(lc.Start(ctx, ipn.Options{}))
}

// TsnetLogout logs the node of sd out.
//
// The node turns itself off, and it asks the control server to expire
// its node key. It then deletes its login profile and starts an empty
// one (ipnlocal, Logout). A node without a node key answers at once.
//
//export TsnetLogout
func TsnetLogout(sd C.int, timeoutMs C.int) C.int {
	s, lc, rc := localClientOf(sd)
	if lc == nil {
		return rc
	}
	ctx, cancel := context.WithTimeout(context.Background(), callBound(timeoutMs))
	defer cancel()
	return s.recErr(lc.Logout(ctx))
}

// TsnetEditPrefs applies one prefs edit to the node of sd.
//
// maskedJSON holds an ipn.MaskedPrefs in its JSON form. The node
// changes only the fields whose Set flag is true.
//
// An edit that sets LoggedOut to false is the restore of a failed
// logout. The logout attempt cleared the node key of the control
// client, even though the request failed (controlclient, TryLogout).
// The prefs alone do not bring the key back. A start with no options
// therefore follows the edit. The start builds a new control client
// from the stored prefs, and that client takes the stored node key.
//
//export TsnetEditPrefs
func TsnetEditPrefs(sd C.int, maskedJSON *C.char, timeoutMs C.int) C.int {
	s, lc, rc := localClientOf(sd)
	if lc == nil {
		return rc
	}
	var mp ipn.MaskedPrefs
	if err := json.Unmarshal([]byte(C.GoString(maskedJSON)), &mp); err != nil {
		return s.recErr(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), callBound(timeoutMs))
	defer cancel()
	if _, err := lc.EditPrefs(ctx, &mp); err != nil {
		return s.recErr(err)
	}
	if mp.LoggedOutSet && !mp.LoggedOut {
		return s.recErr(lc.Start(ctx, ipn.Options{}))
	}
	return s.recErr(nil)
}
