# looptier

Cross-platform, decentralized device connection and remote control tool.

LoopTier gives remote desktop, terminal, file, clipboard, and agent access between
the devices of one user. The transport layer makes devices reachable. LoopTier owns
device identity, trust, authorization, and end-to-end encryption in the application
layer.

## Status

The identity layer is under development. Two commands exist:

- `lptr service run` -- start the service and create or load the device identity.
- `lptr point self` -- show the local device identity (read-only).

Build and test:

```
cargo build --workspace
cargo nextest run
```

## Data directory

LoopTier stores the device identity under `$XDG_DATA_HOME/looptier/identity/` on
Linux and `~/Library/Application Support/LoopTier/identity/` on macOS. The identity
file holds the X25519 private key.

On Linux, exclude the `looptier/identity/` directory from system backups. The
directory holds private key material that must not be duplicated. On macOS, the
service sets the Time Machine exclusion attribute automatically.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option.
