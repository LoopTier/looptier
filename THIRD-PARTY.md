# Third-party notices

This file lists the third-party components that `lptr` links or embeds.

## libtailscale

- Source: https://github.com/tailscale/libtailscale
- License: BSD-3-Clause
- Pin: commit 59d4bb8
- Submodule: `third_party/libtailscale`
- Usage: embedded userspace Tailscale node (c-archive, linked when
  the `net-tailscale` feature is on)
- Embeds: tailscale.com v1.94.1 (the Go runtime ships inside lptr)

## EasyTier

- Source: https://github.com/EasyTier/EasyTier
- License: LGPL-3.0-or-later
- Pin: commit 81487c3
- Usage: embedded userspace EasyTier instance (Rust crate, linked when
  the `net-easytier` feature is on)
- Compliance: the entire lptr source is public (Apache-2.0 + MIT).
  LGPL-3.0 section 4(d)(0) is satisfied because recombination is
  possible from the published source. The project decision record covers the
  acceptance.
- Crates: `easytier`, `easytier-core`, `easytier-ffi`, `easytier-proto`
- Local patch: `easytier-core` is vendored from the same pin.
  Its network identity and handshake diagnostics redact credential values.
  Operational values and serialization remain unchanged.

## clap_complete

- Source: https://github.com/clap-rs/clap
- License: MIT OR Apache-2.0
- Pin: version 4.6.9 (`Cargo.lock`)
- Usage: `lptr completions` writes the bash, zsh, and fish scripts
  from the command parser.

## clap_mangen

- Source: https://github.com/clap-rs/clap
- License: MIT OR Apache-2.0
- Pin: version 0.3.4 (`Cargo.lock`)
- Usage: the hidden `lptr man` writes the manual page from the
  command parser.

## roff

- Source: https://github.com/rust-cli/roff-rs
- License: MIT OR Apache-2.0
- Pin: version 1.1.1 (`Cargo.lock`)
- Usage: `clap_mangen` writes the manual page in the roff form
  through it.
