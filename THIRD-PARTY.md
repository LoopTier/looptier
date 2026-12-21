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
- License texts: see "License text of libtailscale" and "License text of
  Tailcat and Tailscale" below.

## Tailcat

- Source: https://github.com/tailscale/tailcat
- License: BSD-3-Clause
- Version: v0.8.0 (module `github.com/tailscale/tailcat`)
- Usage: tunnel library inside the libtailscale c-archive. The build adds it
  only when the `net-tailcat` feature is on.
- License text: see "License text of Tailcat and Tailscale" below.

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

## License text of libtailscale

```text
BSD 3-Clause License

Copyright (c) 2023 Tailscale & AUTHORS.
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## License text of Tailcat and Tailscale

This one text covers two components: Tailcat v0.8.0 and Tailscale v1.106.3
(module `tailscale.com`). Their `LICENSE` files are identical.

```text
BSD 3-Clause License

Copyright (c) 2020 Tailscale Inc & contributors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
