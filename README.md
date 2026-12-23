# looptier-core

English | [简体中文](README.zh-Hans.md) | [繁體中文](README.zh-Hant.md) | [日本語](README.ja.md) | [한국어](README.ko.md)

Cross-platform, decentralized device connection and remote control tool.

LoopTier gives terminal, file, clipboard, and agent access between
the devices of one user. The transport layer makes devices reachable. LoopTier owns
device identity, trust, authorization, and end-to-end encryption in the application
layer.

## Status

LoopTier is under development. The `lptr` command runs on Linux and macOS.
The present release is the pre-release `v0.1.0-rc.6`. It has an archive for each of
these platforms:

| System | Processor | Needs |
| --- | --- | --- |
| Linux | x86_64, aarch64, armv7 | glibc 2.35 or later |
| macOS | Apple silicon, Intel | macOS 13 or later |

## Install

This command installs the pre-release `v0.1.0-rc.6`:

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/download/v0.1.0-rc.6/install.sh | sh
```

The next command installs the latest stable release. It works from the first
stable release, because a pre-release is never the latest release:

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/latest/download/install.sh | sh
```

The script downloads the archive of your platform and compares its SHA-256 value
with the file `SHA256SUMS` of the release. If the values differ, it installs nothing.
It puts `lptr` into `~/.local/bin`. It puts the completion scripts and the manual
page below your home folder. It needs no root right, and it edits no shell file. If
the install folder is not on your `PATH`, the script prints the line to add. At the
end, it runs `lptr service upgrade`. That command moves an installed Service to the
new build.

The script reads these variables:

- `LPTR_INSTALL_DIR` -- the install folder.
- `LPTR_VERSION` -- the version to install, for example `0.1.0-rc.6`.

Set a variable for `sh`, after the pipe character:

```
curl -fsSL https://github.com/LoopTier/looptier-core/releases/download/v0.1.0-rc.6/install.sh | LPTR_INSTALL_DIR="$HOME/bin" sh
```

### Homebrew

The repository `LoopTier/homebrew-tap` holds the Homebrew formula of `lptr`. The
formula covers each platform of the table except armv7. The formula of a pre-release
is on the branch `prerelease`. The default branch gets the formula of each stable
release. Homebrew does not start or move the Service. After the first install, do
the first steps below. After each upgrade, run `lptr service upgrade`.

### First steps

1. Show the version and the commit of the build:

   ```
   lptr --version
   ```

2. Install the Service and start it. On Linux, it runs under the systemd user
   manager. On macOS, it runs under launchd.

   ```
   lptr service install
   ```

3. Show the state of the Service:

   ```
   lptr service status
   ```

4. Show the Point ID of this device:

   ```
   lptr point self
   ```

On macOS, a limit applies to the embedded networks of the installed Service. Read
[macOS local network permission](#macos-local-network-permission).

## Usage

A Point is one device of the user. Before a Point can control another Point, link
the two Points. In these steps, the Controller is the Point that gets control. The
Target is the other Point. The Service must run on both.

1. On the Controller, run `lptr point discover`. It finds the Points on the local
   network. On Linux, local discovery needs the Avahi daemon on both Points.
2. On the Controller, run `lptr control request k7qm`. Replace `k7qm` with the first
   four or more characters of the Point ID of the Target.
3. On the Target, run `lptr grant requests`. It lists the request with its ID.
4. On the Target, run `lptr grant allow 3fa9c01b`. Replace `3fa9c01b` with the
   request ID.
5. The Controller shows a row of symbols. On the Target, pick the card with the same
   symbols.

This table has one example for each command group. `k7qm` stands for the linked Point:

| Example | Result |
| --- | --- |
| `lptr service logs` | Reads the log of the Service. |
| `lptr point ping k7qm` | Sends ping probes to a Point through the secure channel. |
| `lptr control list` | Lists the Points that this Point controls. |
| `lptr grant list` | Lists the Points that control this Point. |
| `lptr network list` | Lists the network profiles. |
| `lptr process list` | Lists the processes that this Point runs for Controllers. |
| `lptr status` | Shows the status overview. |
| `lptr terminal exec k7qm -- uname -a` | Runs one command on a Point and prints its output. |
| `lptr clipboard set k7qm hello` | Sets the clipboard of a Point to a text. |
| `lptr file ls k7qm:~` | Lists the home folder of the Point user. |
| `lptr agent list k7qm` | Lists the coding agents of a Point. |
| `lptr holder restart --dry-run` | Runs the checks of a session holder restart, and changes nothing. |
| `lptr completions bash` | Prints the completion script for bash. |

`lptr <group> --help` lists the commands or the options of a group.
`lptr <group> <command> --help` shows one command. The manual page `lptr.1` lists the
command groups.

## Build and test from source

The build needs these tools:

- Rust 1.95 or later. The release build uses Rust 1.99.0.
- Go on the `PATH`. The embedded Tailscale node is Tailscale v1.106.3, and its build
  needs Go 1.27.4. If your Go has another version, the build downloads Go 1.27.4.
  The oldest macOS for `lptr` is macOS 13, the floor of Go 1.27.
- A C compiler. The `aws-lc-rs` crypto provider of the secure channel needs it. The
  provider needs no cmake and no bindgen.
- libclang. The build of the EasyTier network uses bindgen, and bindgen needs it.
- `protoc`. The release build uses version 28.3. Set the variable `PROTOC` to the
  path of the program.
- The Git submodule `third_party/libtailscale`.

Get the source and build `lptr`:

```
git clone --recurse-submodules https://github.com/LoopTier/looptier-core
cd looptier-core
cargo build --locked --release --package lptr
```

The program is `target/release/lptr`.

No shipped build uses `--all-features`. Three features of `lptr-transport` serve
tests alone: `tsnet-test-hooks`, `close-test-hooks`, and `easytier-test-hooks`.
Other crates have test features with the names `test-hooks` and `test-util`.
Cargo offers no way to keep a feature out of `--all-features`. That flag
therefore puts the test hooks into the binary. Build a release artifact with the
default features. The evidence runs use the default features and the feature-off
sets.

Build the workspace and run the tests. The tests need `cargo-nextest`:

```
cargo build --workspace
cargo nextest run
```

The integration tests need the headscale test fixture. The tests read the
`HEADSCALE_PATH` environment variable first. They then look for
`~/.cache/looptier-test/net-env/headscale`. An absent fixture fails the test
suite. The failure is loud by design, because a skip hides the overlay tests on
a broken host.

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

LoopTier is licensed under the [Apache License, Version 2.0](LICENSE-APACHE).
