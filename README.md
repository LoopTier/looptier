# looptier

Cross-platform, decentralized device connection and remote control tool.

LoopTier gives remote desktop, terminal, file, clipboard, and agent access between
the devices of one user. The transport layer makes devices reachable. LoopTier owns
device identity, trust, authorization, and end-to-end encryption in the application
layer.

## Status

LoopTier is under development. The `lptr` command runs on Linux and macOS. It has
these command groups:

- `lptr service` -- manage the Service.
- `lptr point` -- the device identity and the operations of a Point.
- `lptr control` -- the Points that this Point controls.
- `lptr grant` -- the Points that control this Point.
- `lptr network` -- the network profiles.
- `lptr process` -- the processes that this Point runs for Controllers.
- `lptr status` -- the status overview.
- `lptr terminal` -- commands and terminal sessions on a Point.
- `lptr clipboard` -- the clipboard of a Point.
- `lptr file` -- the files of a Point.
- `lptr agent` -- the coding agents of a Point.
- `lptr holder` -- restart or stop the session holder of a Point.
- `lptr completions` -- print the completion script of a shell.

`lptr <group> --help` lists the commands or the options of a group.

Build and test:

```
cargo build --workspace
cargo nextest run
```

The embedded Tailscale node is Tailscale v1.106.3. Its build needs Go 1.27.4.
The oldest macOS for `lptr` is macOS 13, the floor of Go 1.27.

The secure channel uses the `aws-lc-rs` crypto provider. Its build needs a C
compiler on the host. It needs no cmake and no bindgen.

No shipped build uses `--all-features`. Two features of `lptr-transport` serve
its tests alone: `tsnet-test-hooks` and `close-test-hooks`. Cargo offers no way
to keep a feature out of `--all-features`. That flag therefore puts both test
hooks into the binary. Build a release artifact with the default features. The
evidence runs use the default features and the feature-off sets.

The integration tests need the headscale test fixture. The tests read the
`HEADSCALE_PATH` environment variable first. They then look for
`~/.cache/looptier-test/net-env/headscale`. The pinned version is v0.29.3. An
absent fixture fails the test suite. The failure is loud by design, because a
skip hides the overlay tests on a broken host.

## Versions

A 0.x release gives no promise for the wire version. Two devices with
different 0.x releases can fail to connect. Use the same release on each
device. `CHANGELOG.md` lists the changes of each release.

## Secure channel

Every connection starts with an 8-byte plaintext preamble. The preamble carries
the magic word `LPTR`, the protocol version 5, and one dial intent byte. The
intent is a link dial or a linked dial. The listener reads the preamble and
selects its policy before any TLS byte.

A TLS 1.3 handshake follows the preamble. Both ends present a raw public key
(RFC 7250), not an X.509 certificate. The application protocol name is
`lptr/2`, and both ends require it. The signature scheme is
`ecdsa_secp256r1_sha256`. The key exchange offers X25519. It prefers the
post-quantum hybrid group when the provider carries it.

The frames of the inner protocol run on the TLS byte stream. The TLS record
layer carries the encryption, the replay protection, and the key updates.

## Device identity

The device key is a P-256 signing key. The Point ID is the base32 form of the
SHA-256 hash over the public key document. The private key stays behind a
signer interface. The interface gives the public key, a signature, and the
place of the key. It returns no private key bytes.

The identity file is `identity/identity.toml` in the data directory. It carries
the schema version 2 and the name of the signer. It also carries the public
key, the display name, and the creation time. The software signer stores its
private key in that file. Another signer holds the key itself and writes none.

### An old identity

The service refuses an identity file of the retired version 1. It creates no
key, and it converts no key. Move three items away and start the service again:
the `identity` directory, `trust.json`, and `paths.json`. The network profiles
stay. The service then creates a new identity with a new Point ID. Link every
device again after that move.

## Data directory

LoopTier stores the device identity under `$XDG_DATA_HOME/looptier/identity/` on
Linux and `~/Library/Application Support/LoopTier/identity/` on macOS.

On Linux, exclude the `looptier/identity/` directory from system backups. The
directory holds private key material that must not be duplicated. On macOS, the
service sets the Time Machine exclusion attribute automatically.

## Embedded network state and logs

Each embedded network keeps its own state directory under the data
directory. The embedded Tailscale node makes its own directory
private. The mode is 0700. Only the user of the service can read it.

The node writes its own log ring into that directory. The ring holds a
bounded amount of text and stays on the device. LoopTier turns the log
upload off, so no node sends its log to the log service of Tailscale.

The node also sends each log line to the service. The service removes
the auth key and the join secret from the line. It keeps the last
lines in memory. It writes the line to its own tracing at debug level.
It writes no node log file of its own.

A `TS_DEBUG_*` environment variable on the service raises the detail
of the node log. It is a debugging choice of the operator. The extra
detail goes into the local ring in the state directory. Remove the
variable after the debugging session.

## macOS local network permission

The embedded networks send unicast traffic on the local network. macOS holds
that traffic behind the Local Network permission. macOS gives the permission to
an application. The service binary carries no bundle identity of its own. It
therefore runs under the permission of the application that starts it.

Start the service in one of these two ways:

1. Run `lptr service run` in Terminal.app. Terminal.app holds the grant. The
   service works under it.
2. Ship the binary inside an application bundle. The bundle declares
   `NSLocalNetworkUsageDescription` in its `Info.plist`. macOS then asks the
   user for the permission.

An ssh session and a launch agent carry no grant. macOS shows no prompt in that
case. It drops the LAN unicast traffic of the service in silence. The embedded
network then fails to reach a control server on the local network. The join
reports a dial failure.

## Security

To report a vulnerability, read [SECURITY.md](SECURITY.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option.
