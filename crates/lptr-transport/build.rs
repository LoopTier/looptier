//! Build script for lptr-transport.
//!
//! When the `net-tailscale` feature is enabled, this script compiles
//! the libtailscale Go source into a C archive (`libtailscale.a`) and
//! tells cargo to link it. The Go toolchain must be on PATH.
//!
//! # The overlay
//!
//! `third_party/libtailscale` is a submodule that points at the
//! upstream commit, so the build never writes into that tree. The Go
//! files in `go/` are the overlay of this crate. The script copies the
//! submodule source into `OUT_DIR`, copies the overlay files over it,
//! and builds the archive from the result. An overlay file declares
//! `package main`, the package of the submodule, so it can use the
//! server table and the helper functions of the upstream source.
//!
//! An overlay file must not replace an upstream file. The copy would
//! then hide an upstream change without a build error. Add a new file
//! name instead.
//!
//! # The Go module files
//!
//! This crate owns the module requirements of the archive. The overlay
//! holds a `go.mod` and a `go.sum`, and exactly these two files replace
//! the files of the submodule. They name the Tailscale release and the
//! Go version of the build. The copy refuses every other name of the
//! submodule (`build_support/overlay.rs`).
//!
//! # The test hooks
//!
//! The overlay holds the knobs, the observers, and the counters of
//! the tests of this crate. They stand behind the Go build tag
//! `looptier_testhooks`. This script passes the tag when the cargo
//! feature `tsnet-test-hooks` is on. A build without that feature
//! links an archive without those symbols.
//!
//! The same condition sets the cfg flag `looptier_test_hooks` for the
//! Rust sources of this crate. One decision therefore covers the Go
//! side and the Rust side. A declaration of a hook symbol can never
//! stand in a build whose archive holds no such symbol.
//!
//! Cargo offers no way to keep a feature out of `--all-features`. A
//! workspace build with that flag still turns the hooks on. See the
//! crate documentation for the rule that covers a shipped build.
//!
//! # The version stamp
//!
//! The archive build carries no module build info, so the node would
//! report a version that ends in `-ERR-BuildInfo`. The script reads the
//! version of the `tailscale.com` requirement from the copied go.mod
//! file, which is the go.mod file of this crate. It passes that version
//! to the Go linker as the two version stamps. A go.mod file without the requirement gives a build
//! without a stamp and one cargo warning.

#[cfg(feature = "net-tailscale")]
#[path = "build_support/version_stamp.rs"]
mod version_stamp;

#[cfg(feature = "net-tailscale")]
#[path = "build_support/overlay.rs"]
mod overlay;

fn main() {
    // The cfg flag rides the test hook feature. The flag stands for
    // every target of this crate: the library, the unit tests, and
    // the integration tests.
    println!("cargo::rustc-check-cfg=cfg(looptier_test_hooks)");
    #[cfg(feature = "tsnet-test-hooks")]
    println!("cargo::rustc-cfg=looptier_test_hooks");
    #[cfg(feature = "net-tailscale")]
    build_libtailscale();
}

#[cfg(feature = "net-tailscale")]
fn build_libtailscale() {
    use std::path::PathBuf;
    use std::process::Command;

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let libtailscale_dir = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("third_party")
        .join("libtailscale");

    if !libtailscale_dir.join("tailscale.go").exists() {
        panic!(
            "libtailscale source not found at {}. \
             Run: git submodule update --init third_party/libtailscale",
            libtailscale_dir.display()
        );
    }

    let go = which_go().unwrap_or_else(|| {
        panic!(
            "the Go toolchain is required to build the Tailscale stack. \
             Install Go and add it to PATH."
        );
    });

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let archive = out_dir.join("libtailscale.a");

    // Some filesystems do not support the POSIX locks that Go
    // requires. Build from a copy under OUT_DIR.
    let local_src = out_dir.join("libtailscale-src");
    copy_dir_recursive(&libtailscale_dir, &local_src);

    // Add the overlay files of this crate. They join the same Go
    // package as the submodule source. The module files of this crate
    // replace the module files of the submodule.
    let overlay_dir = manifest_dir.join("go");
    if let Err(e) = overlay::copy_overlay(&overlay_dir, &local_src) {
        panic!("{e}");
    }

    // Read the Go version from the copied go.mod, the file of this
    // crate. Prefer a `toolchain` directive; fall back to `go`.
    let toolchain_version = read_go_version(&local_src.join("go.mod"));

    println!("cargo::rerun-if-changed={}", libtailscale_dir.display());
    println!("cargo::rerun-if-changed={}", overlay_dir.display());

    // `-trimpath` keeps the absolute paths of the build machine out of
    // the archive. Without it the archive records the `OUT_DIR` path
    // and the module cache path of the builder.
    let mut cmd = Command::new(&go);
    cmd.args([
        "build",
        "-buildmode=c-archive",
        "-buildvcs=false",
        "-trimpath",
    ]);

    // The test hooks of the overlay stand behind a Go build tag. The
    // cargo feature of this crate turns them on for the tests of the
    // crate, and for no other build. The tunnel of the Tailcat library
    // stands behind a second tag, which the feature `net-tailcat`
    // turns on.
    let tags: Vec<&str> = [
        (cfg!(feature = "tsnet-test-hooks"), "looptier_testhooks"),
        (cfg!(feature = "net-tailcat"), "looptier_tailcat"),
    ]
    .into_iter()
    .filter_map(|(on, tag)| on.then_some(tag))
    .collect();
    if !tags.is_empty() {
        cmd.args(["-tags", &tags.join(",")]);
    }

    // Stamp the version of the Tailscale module into the node. A
    // missing requirement line keeps the build, without a stamp.
    let go_mod_path = local_src.join("go.mod");
    let go_mod = std::fs::read_to_string(&go_mod_path).unwrap_or_default();
    match version_stamp::tailscale_version(&go_mod) {
        Some(ver) => {
            if let Err(why) = version_stamp::stable_release(ver) {
                println!(
                    "cargo::warning=the tailscale.com requirement {ver} is no stable \
                     release ({why:?}); the node reports an unstable build"
                );
            }
            cmd.arg(format!("-ldflags={}", version_stamp::stamp_ldflags(ver)));
        }
        None => println!(
            "cargo::warning=no tailscale.com requirement in {}; \
             the Tailscale node carries no version stamp",
            go_mod_path.display()
        ),
    }

    cmd.args(["-o", archive.to_str().unwrap(), "."])
        .current_dir(&local_src)
        .env("CGO_ENABLED", "1");

    // Pin the toolchain to the version declared in go.mod. Go
    // auto-downloads the exact toolchain on first use.
    if let Some(ref ver) = toolchain_version {
        cmd.env("GOTOOLCHAIN", format!("go{ver}"));
    }

    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("failed to run go build: {e}"));

    if !status.success() {
        panic!("go build -buildmode=c-archive failed");
    }

    println!("cargo::rustc-link-search=native={}", out_dir.display());
    println!("cargo::rustc-link-lib=static=tailscale");

    // The Go runtime needs pthreads and the resolver.
    #[cfg(target_os = "linux")]
    {
        println!("cargo::rustc-link-lib=dylib=pthread");
        println!("cargo::rustc-link-lib=dylib=resolv");
    }
    #[cfg(target_os = "macos")]
    {
        println!("cargo::rustc-link-lib=dylib=resolv");
        println!("cargo::rustc-link-lib=framework=CoreFoundation");
        println!("cargo::rustc-link-lib=framework=Security");
    }
}

/// Read the Go version from go.mod.
///
/// Prefers a `toolchain goX.Y.Z` directive. Falls back to the `go X.Y`
/// directive. Returns `None` when neither is found.
#[cfg(feature = "net-tailscale")]
fn read_go_version(go_mod: &std::path::Path) -> Option<String> {
    let content = std::fs::read_to_string(go_mod).ok()?;
    // Look for `toolchain goX.Y.Z` first.
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("toolchain") {
            let ver = rest.trim().strip_prefix("go").unwrap_or(rest.trim());
            if !ver.is_empty() {
                return Some(ver.to_string());
            }
        }
    }
    // Fall back to the `go X.Y` directive.
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("go ") && !trimmed.starts_with("go.") && !trimmed.contains("module")
        {
            let ver = trimmed.strip_prefix("go ").unwrap_or("").trim();
            if !ver.is_empty() {
                return Some(ver.to_string());
            }
        }
    }
    None
}

#[cfg(feature = "net-tailscale")]
fn which_go() -> Option<String> {
    let candidate = "go";
    if std::process::Command::new(candidate)
        .arg("version")
        .output()
        .is_ok()
    {
        return Some(candidate.to_string());
    }
    None
}

#[cfg(feature = "net-tailscale")]
fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
    if dst.exists() {
        std::fs::remove_dir_all(dst).unwrap();
    }
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let dest = dst.join(entry.file_name());
        if path.is_dir() {
            if entry.file_name() == ".git" {
                continue;
            }
            copy_dir_recursive(&path, &dest);
        } else {
            std::fs::copy(&path, &dest).unwrap();
        }
    }
}
