//! Build script for lptr-transport.
//!
//! When the `net-tailscale` feature is enabled, this script compiles
//! the libtailscale Go source into a C archive (`libtailscale.a`) and
//! tells cargo to link it. The Go toolchain must be on PATH.

fn main() {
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

    // Read the Go version from go.mod so a submodule bump keeps
    // working. Prefer a `toolchain` directive; fall back to `go`.
    let toolchain_version = read_go_version(&local_src.join("go.mod"));

    println!("cargo::rerun-if-changed={}", libtailscale_dir.display());

    let mut cmd = Command::new(&go);
    cmd.args([
        "build",
        "-buildmode=c-archive",
        "-buildvcs=false",
        "-o",
        archive.to_str().unwrap(),
        ".",
    ])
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
    for candidate in &["go"] {
        if std::process::Command::new(candidate)
            .arg("version")
            .output()
            .is_ok()
        {
            return Some(candidate.to_string());
        }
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
