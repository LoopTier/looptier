# Changelog

This file lists the notable changes of each release.
Its form follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0-rc.6]

### Changed

- With no installed service, `lptr service upgrade` names the next step: `lptr service install`.

### Fixed

- On a Tailcat network, connections to a Point could fail until the local Service restarted. The cause was a failed first connection, followed by a restart of the other Point.
- With no installed service, `lptr service upgrade` failed on a host with no reachable user service manager. The install script then ended with an error too.
- Ctrl-C at the start of `lptr file get`, `lptr file put`, or `lptr file rm` could end the command with no cleanup. A `get` could then leave its hidden temporary file.

## [0.1.0-rc.5]

### Added

- The `lptr` command for Linux and macOS.
- A Service that runs under the user service manager: systemd on Linux and launchd on macOS (`lptr service`).
- A device identity with a P-256 device key and a Point ID (`lptr point`).
- A secure channel: TLS 1.3 with raw public keys, after an 8-byte preamble.
- Links between Points, and the rights that one Point gives to another (`lptr control` and `lptr grant`).
- Network profiles for the embedded Tailscale, EasyTier, and Tailcat networks, and a view of the local network (`lptr network`).
- Commands and terminal sessions on a Point (`lptr terminal`).
- The clipboard of a Point: text and PNG images (`lptr clipboard`).
- The files of a Point: list, read, copy, move, and remove (`lptr file`).
- The coding agents of a Point and their sessions (`lptr agent`).
- The processes that a Point runs for other Points (`lptr process`).
- A session holder that keeps the sessions alive when the Service restarts (`lptr holder`).
- A status overview with a JSON form and a watch form (`lptr status`).
- Completion scripts for bash, zsh, and fish (`lptr completions`).
- `lptr --version` prints the version and the commit of the build.
- The release archives carry platform names: `linux-x86_64`, `linux-aarch64`, `linux-armv7`, `macos-x86_64`, and `macos-aarch64`.
- The license of the project is Apache-2.0.
