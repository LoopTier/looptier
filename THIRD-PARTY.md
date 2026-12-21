# Third-party notices

This file lists the third-party components that `lptr` links or embeds.

## libtailscale

- Source: https://github.com/tailscale/libtailscale
- License: BSD-3-Clause
- Pin: commit 0f16785
- Submodule: `third_party/libtailscale`
- Usage: embedded userspace Tailscale node (c-archive, linked when
  the `net-tailscale` feature is on)
- Embeds: Tailscale v1.106.3 (module `tailscale.com`, BSD-3-Clause), built
  with Go 1.27.4. The Go runtime ships inside lptr.

## Tailcat

- Source: https://github.com/tailscale/tailcat
- License: BSD-3-Clause
- Version: v0.8.0 (module `github.com/tailscale/tailcat`)
- Usage: tunnel library inside the libtailscale c-archive. The build adds it
  only when the `net-tailcat` feature is on.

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

## signal-hook-registry

- Source: https://github.com/vorner/signal-hook (crate `signal-hook-registry`)
- License: MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE` in the copy)
- Version: 1.4.8, from crates.io
- Usage: the signal registry of tokio. It installs each process signal handler.
- Local patch: `vendor/signal-hook-registry` adds `SA_ONSTACK` to the flags of
  each handler install. `vendor/signal-hook-registry/PATCHES.md` gives the reason.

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
