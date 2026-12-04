//! The build script of the build crate: it makes the build text.
//!
//! The script reads its inputs from the environment of cargo. The work
//! is in `build_support/build_script.rs`, where the unit tests of the
//! crate reach it. The script prints each line of that work.

#[path = "build_support/build_text.rs"]
mod build_text;

#[path = "build_support/build_script.rs"]
mod build_script;

use std::path::PathBuf;

fn main() {
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let variable =
        std::env::var_os(build_text::COMMIT_VAR).map(|value| value.to_string_lossy().into_owned());
    // The crate lives at `crates/lptr-build` of the core tree.
    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let tree = manifest_dir.join("..").join("..");
    for line in build_script::script_lines(&tree, &version, variable.as_deref()) {
        println!("{line}");
    }
}
