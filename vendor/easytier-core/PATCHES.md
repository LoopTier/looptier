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

The patch touches three files.
Each patched block carries a "LoopTier patch" comment.

`src/events.rs` adds the notices at the end of the file:

- `PeerNotice` holds the instance identifier, the network name of the instance, and the kind of change.
- `PeerNoticeKind` holds the four peer events and `RoutesChanged`, which carries a copy of the route list.
- `PeerRoute` holds the peer id, host name, IPv4 address, hop count, and public-server flag of one route.
- `PeerRoute` also holds the next-hop peer id and the latency-first path latency (`path_latency_latency_first`).
- The next hop names the relay of a route with a hop count above 1.
- `observe_peer_notices` registers an observer and returns its drop handle and its receiver.
- `publish_peer_notice`, `route_list_key`, `publish_route_list`, and `forget_route_list` are crate-private.

`src/peers/context.rs` changes `CorePeerContext::issue_event`.
It maps each peer event to a notice and publishes it after the send on the peer event channel.

`src/peers/route/peer_ospf_route.rs` adds the route notice:

- `OspfRouteTable::route_peer_versions` lists the routed peers and their info versions.
- `PeerRouteServiceImpl` gains two fields: `notified_route_peers` and `route_list_key`.
- `update_route_table` ends with a call of `notify_route_change`.
- `notify_route_change` gives one notice when the listed peers or their info versions changed.
- The notice copies `next_hop_peer_id` and `path_latency_latency_first` from `list_routes`.
- The first rebuild of a route service always gives one.
- It reads the table, compares, and sends under one lock.
- The `Drop` of `PeerRouteServiceImpl` forgets the kept list of the service.

The unit of change is one route-table rebuild:

- Each notice carries a copy of the route table at its read in `notify_route_change`.
- A state that a later rebuild replaced before that read gives no notice.
- Notices come in rebuild order: the order of the table reads under the notice lock.
- The core can merge two concurrent route updates into one rebuild.
- That rebuild then gives one notice. The table never holds a state between the two updates.
- The patch makes no stronger ordering claim. It does not serialize the route updates of the core.

The observer rule:

- Each observer is the sender of an unbounded channel, so a send never blocks a core task.
- No host code runs on a core task or on the route rebuild.
- The core sends under the lock of the observer list, so every observer sees one order.
- The last list of each running route service stays kept, and a new observer gets it first.
- A host therefore needs no read of its own.

Each notice names its instance with the identifier of the node config (`instance_id`).
The host must set `instance_id` in the node config before the start.
Without it, the config makes a random identifier that the host never sees.
The host then cannot keep the notices of its own instance apart from the others.

A host that cannot install the instance event sink uses these notices.
The instance event sink, the peer event channel, and the route table remain unchanged.
The patch adds no timer, no protocol message, and no network behavior.

## An RST on the drop of a data plane stream

The patch touches three files of `src/gateway/smoltcp/tokio_smoltcp/`.
Each patched block carries a "LoopTier patch" comment.

Upstream, the drop of a `SocketHandle` removes the smoltcp socket from the set.
smoltcp documents that removal as state-neutral, so no FIN and no RST leave.
The peer of a dropped stream then learns the end only through its own timeouts.

`socket_allocator.rs`:

- `ResetSockets` holds the handles of aborted sockets and the notify of the reactor.
- `SocketAlloctor::new` takes that notify; `Reactor::new` passes its own.
- A TCP handle (`new_tcp_socket`, `own_socket`) carries the reset list. A UDP handle carries none.
- The drop of a TCP handle with a remote endpoint aborts the socket, outside TIME-WAIT.
- It then queues the handle and notifies the reactor. Other sockets go at once, as before.
- `remove_reset_sockets` removes a queued socket when it has no remote endpoint.
- smoltcp clears that endpoint after it dispatches the single RST of an aborted socket.

`reactor.rs` calls `remove_reset_sockets` after each poll, under the socket set lock.
The lock order stays the socket set, then the reset list.

`socket.rs` adds the test `dropping_an_open_stream_sends_one_rst_and_frees_the_socket`.
It also adds `dropping_a_stream_in_time_wait_sends_no_rst_and_frees_the_socket` for the TIME-WAIT exception.

The patch adds no timer and no protocol message. An open stream ends with one RST, not a FIN.
The upstream path: commit f26c2aa14 added `submit_tcp_shutdown_write` to the data plane session.
The native FFI has no export of it at that commit.
After a re-pin with such an export, the host can send a FIN before the resource close.
A stream that drops without that call still needs this patch.

## Standalone manifest

The manifest sets the inherited edition to 2024.
It sets the inherited minimum Rust version to 1.95.
The local license path points to the copied upstream license.
The `easytier-proto` dependency uses the upstream Git pin.
Its feature and default-feature settings remain unchanged.
