//! Build script for lptr-transport.
//!
//! When the `net-tailscale` feature is enabled, this script copies the
//! libtailscale Go source to a local directory (to avoid NFS lock
//! issues) and compiles it into a C archive. The Go toolchain must be
//! on PATH.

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

    // Find go on PATH.
    let go = which_go().unwrap_or_else(|| {
        panic!(
            "the Go toolchain is required to build the Tailscale stack. \
             Install Go >= 1.25.5 and add it to PATH."
        );
    });

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let archive = out_dir.join("libtailscale.a");

    // Copy the source to a local directory to avoid NFS file-lock
    // issues with Go module operations.
    let local_src = out_dir.join("libtailscale-src");
    copy_dir_recursive(&libtailscale_dir, &local_src);

    // Only rebuild when the source changes.
    println!("cargo::rerun-if-changed={}", libtailscale_dir.display());

    let status = Command::new(&go)
        .args([
            "build",
            "-buildmode=c-archive",
            "-buildvcs=false",
            "-o",
            archive.to_str().unwrap(),
            ".",
        ])
        .current_dir(&local_src)
        .env("CGO_ENABLED", "1")
        .status()
        .unwrap_or_else(|e| panic!("failed to run go build: {e}"));

    if !status.success() {
        panic!("go build -buildmode=c-archive failed");
    }

    // Tell cargo to link the archive.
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

#[cfg(feature = "net-tailscale")]
fn which_go() -> Option<String> {
    for candidate in &["go", "go1.27"] {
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
            // Skip .git directories.
            if entry.file_name() == ".git" {
                continue;
            }
            copy_dir_recursive(&path, &dest);
        } else {
            std::fs::copy(&path, &dest).unwrap();
        }
    }
}
