//go:build !looptier_testhooks

// SPDX-License-Identifier: MIT OR Apache-2.0

// The empty test hooks of the libtailscale overlay.
//
// A build without the Go build tag looptier_testhooks takes this file
// instead of `looptier_testhooks.go`. Each function here does
// nothing, and the Go compiler removes the call. The shipped archive
// therefore carries no knob, no observer, and no counter of the test
// build.
//
// The file declares package main, the package of the submodule.
package main

import "C"

// holdStart does nothing without the test hooks.
func holdStart() {}

// holdAccept does nothing without the test hooks.
func holdAccept() {}

// holdDial does nothing without the test hooks.
func holdDial() {}

// holdForward does nothing without the test hooks.
func holdForward() {}

// holdDrainRecheck does nothing without the test hooks.
func holdDrainRecheck() {}

// holdDeferredClose does nothing without the test hooks.
func holdDeferredClose() {}

// holdDeferredLogClose does nothing without the test hooks.
func holdDeferredLogClose() {}

// deferredCloseResult reports the result of the close without a
// change. The test hooks hold the only other form of this function.
func deferredCloseResult(err error) error { return err }

// noteUpCode does nothing without the test hooks.
func noteUpCode(_ C.int) {}

// noteLogFileCreated does nothing without the test hooks.
func noteLogFileCreated() {}

// noteDroppedLogLine does nothing outside the test build.
func noteDroppedLogLine() {}

// noteLogFileClosed does nothing without the test hooks.
func noteLogFileClosed() {}

// notePendingCloseTransfer does nothing without the test hooks.
func notePendingCloseTransfer() {}

// noteServerCloseStart does nothing without the test hooks.
func noteServerCloseStart() {}

// noteDeferredServerClose does nothing without the test hooks.
func noteDeferredServerClose() {}

// noteConnCleanup does nothing without the test hooks.
func noteConnCleanup(_ uint64) {}

// noteCopyExit does nothing without the test hooks.
func noteCopyExit(_ uint64) {}

// noteForwardedConn does nothing without the test hooks.
func noteForwardedConn(_ uint64, _ C.int) {}

// holdConnCleanup does nothing without the test hooks.
func holdConnCleanup(_ uint64) {}

// holdTunnelCall does nothing without the test hooks.
func holdTunnelCall(_ C.int) {}

// tunnelHandOff does nothing without the test hooks.
func tunnelHandOff(_ int) {}

// noteRouteDroppedLine does nothing without the test hooks.
func noteRouteDroppedLine() {}

// holdTunnelDial does nothing without the test hooks.
func holdTunnelDial() {}

// holdTunnelAccept does nothing without the test hooks.
func holdTunnelAccept() {}

// tunnelDropFails gives false without the test hooks.
func tunnelDropFails() bool { return false }

// noteCloseWait does nothing without the test hooks.
func noteCloseWait(_ int32) {}

// noteTunnelCall does nothing without the test hooks.
func noteTunnelCall(_ byte) {}
