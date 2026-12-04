# third_party

This directory holds the Git submodules of upstream projects. Every
submodule points at an upstream commit. Never edit a file inside a
submodule. A local edit blocks the next submodule update and it never
reaches upstream.

## libtailscale

`libtailscale` is the Go c-archive of the `tsnet` package. The build
script of `crates/lptr-transport` builds it and links the archive into
the `lptr` binary.

### The overlay

LoopTier needs one function that upstream does not have: a dial with a
deadline. The upstream `TsnetDial` dials with `context.Background()`, so
a peer that never answers holds the call and its thread forever.

The addition lives in `crates/lptr-transport/go/`, not in the submodule.
The build script:

1. Copies the submodule source into `OUT_DIR`.
2. Copies the files of `crates/lptr-transport/go/` over the copy.
3. Builds the c-archive from the result.

An overlay file declares `package main`, the package of the submodule,
so it uses the server table and the helper functions of the upstream
source. An overlay file must not carry the name of an upstream file:
the build script stops with an error, because a silent replacement
would hide an upstream change.

To add a function, write a new file in `crates/lptr-transport/go/`, mark
the function with `//export`, and bind the export name from Rust.

### The Go module files

The crate owns the module requirements of the archive. Its `go.mod` and
`go.sum` sit in `crates/lptr-transport/go/`. They name the Tailscale
release, the Go version, and every other module of the build. The build
script copies them over the module files of the submodule. These two
names are the only overlay files that replace a submodule file.

A move of the submodule therefore does not move the Tailscale release.
To move the release, change the crate `go.mod`. Then run `go mod tidy`
in a staged copy of the package, and copy both files back.
