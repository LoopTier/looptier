# Patches applied to easytier-core 2.6.4

This directory vendors `easytier-core` from EasyTier commit `81487c3`.
A re-vendor must apply the changes below.

## Network identity diagnostic redaction

Both network identity types use manual `Debug` implementations.
The output keeps the network name and each `Option` state.
It replaces each secret or digest value with `<redacted>`.
Serialization, equality, hashing, and digest generation remain unchanged.

## Handshake diagnostic redaction

A borrowed diagnostic view keeps the safe handshake fields.
It replaces a present network secret digest with `<redacted>`.
The two receive events and nested connection diagnostics use this view.
Malformed packet diagnostics keep the reason, packet type, and size.
They do not format packet payload bytes.
Protocol messages and connection behavior remain unchanged.

## Secure handshake diagnostic redaction

Secure Noise send events retain packet type and peer identifiers.
They do not format the complete protobuf messages.
Completed Noise events retain authentication, identity, network, and feature metadata.
They omit sessions, digests, proofs, and key-bearing objects.
The initiator span skips its root-key argument.
Secure-mode protocol and cryptographic behavior remain unchanged.

## Process-wide peer notices

`events.rs` adds a process-wide list of peer observers.
A host registers one with `observe_peer_notices` and reads the returned receiver.
Each observer is the sender of an unbounded channel, so a send never blocks a core task.
The drop of the returned handle removes the sender.
Each `PeerNotice` holds the instance identifier, the network name of the instance, and the kind of change.
`CorePeerContext::issue_event` gives each peer event to the observers.
The route service gives a `RoutesChanged` notice after a route table rebuild.
It does so only when the listed peers or their info versions changed.
The first rebuild of a route service always gives one.
The notice carries a copy of the route list, so a host needs no read of its own.
The last list of each running route service stays kept, and a new observer gets it first.
A host that cannot install the instance event sink uses these notices.
The instance event sink, the peer event channel, and the route table remain unchanged.
The patch adds no timer, no protocol message, and no network behavior.

## Standalone manifest

The manifest sets the inherited edition to 2024.
It sets the inherited minimum Rust version to 1.95.
The local license path points to the copied upstream license.
The `easytier-proto` dependency uses the upstream Git pin.
Its feature and default-feature settings remain unchanged.
