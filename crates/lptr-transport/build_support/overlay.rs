//! The copy of the overlay files over the staged libtailscale source.
//!
//! The build script includes this file. The integration test
//! `tests/overlay_copy.rs` includes it too, so the replace rule has a
//! test of its own.
//!
//! An overlay file adds a new Go file to the staged package. It must not
//! replace a file of the submodule: a silent replacement would hide an
//! upstream change. The two Go module files are the one exception. This
//! crate owns its module requirements, so its `go.mod` and `go.sum`
//! replace the files of the submodule.

use std::path::Path;

/// The overlay files that replace a file of the submodule.
///
/// Every other overlay file must carry a new name.
pub const MODULE_FILES: [&str; 2] = ["go.mod", "go.sum"];

/// Copy each file of `src` into `dst`.
///
/// The function skips a folder of `src`. It returns an error text when
/// an overlay file other than a module file would replace a file of
/// `dst`. The error comes before the copy of that file, so `dst` keeps
/// the file of the submodule. The build script turns the error into a
/// panic.
pub fn copy_overlay(src: &Path, dst: &Path) -> Result<(), String> {
    let entries =
        std::fs::read_dir(src).map_err(|e| format!("read overlay dir {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read overlay entry: {e}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name();
        let dest = dst.join(&name);
        let module_file = name.to_str().is_some_and(|n| MODULE_FILES.contains(&n));
        if dest.exists() && !module_file {
            return Err(format!(
                "the overlay file {} would replace a file of the libtailscale submodule. \
                 Give the overlay file another name. Only {} may replace a file.",
                dest.display(),
                MODULE_FILES.join(" and ")
            ));
        }
        std::fs::copy(&path, &dest)
            .map_err(|e| format!("copy {} to {}: {e}", path.display(), dest.display()))?;
    }
    Ok(())
}
