//! The replace rule of the overlay copy of the build script.
//!
//! The build script copies the Go files of this crate over a staged
//! copy of the libtailscale submodule. Exactly the two module files may
//! replace a file of the submodule. These tests run the same file
//! against folders of their own, and they read the overlay of the crate.

#[path = "../build_support/overlay.rs"]
mod overlay;

use std::path::Path;

use overlay::{MODULE_FILES, copy_overlay};

/// Write `text` into the file `name` of `dir`.
fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap_or_else(|e| panic!("write {name}: {e}"));
}

/// Read the file `name` of `dir`.
fn read(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"))
}

#[test]
fn the_module_files_replace_the_files_of_the_submodule() {
    let staged = tempfile::tempdir().expect("the staged folder must exist");
    let overlay = tempfile::tempdir().expect("the overlay folder must exist");
    write(staged.path(), "go.mod", "upstream mod");
    write(staged.path(), "go.sum", "upstream sum");
    write(staged.path(), "tailscale.go", "upstream code");
    write(overlay.path(), "go.mod", "crate mod");
    write(overlay.path(), "go.sum", "crate sum");
    write(overlay.path(), "looptier_new.go", "crate code");

    assert_eq!(copy_overlay(overlay.path(), staged.path()), Ok(()));
    assert_eq!(read(staged.path(), "go.mod"), "crate mod");
    assert_eq!(read(staged.path(), "go.sum"), "crate sum");
    assert_eq!(read(staged.path(), "looptier_new.go"), "crate code");
    assert_eq!(read(staged.path(), "tailscale.go"), "upstream code");
}

#[test]
fn another_file_of_the_submodule_is_refused() {
    let staged = tempfile::tempdir().expect("the staged folder must exist");
    let overlay = tempfile::tempdir().expect("the overlay folder must exist");
    write(staged.path(), "tailscale.go", "upstream code");
    write(overlay.path(), "tailscale.go", "crate code");

    let err = copy_overlay(overlay.path(), staged.path())
        .expect_err("an overlay file with the name of a submodule file must be refused");
    assert!(
        err.contains("tailscale.go") && err.contains("would replace a file"),
        "the error must name the file and the rule: {err}"
    );
    assert_eq!(
        read(staged.path(), "tailscale.go"),
        "upstream code",
        "the refusal must keep the file of the submodule"
    );
}

#[test]
fn a_folder_of_the_overlay_is_skipped() {
    let staged = tempfile::tempdir().expect("the staged folder must exist");
    let overlay = tempfile::tempdir().expect("the overlay folder must exist");
    std::fs::create_dir(overlay.path().join("sub")).expect("the sub folder must exist");
    write(overlay.path(), "looptier_new.go", "crate code");

    assert_eq!(copy_overlay(overlay.path(), staged.path()), Ok(()));
    assert!(!staged.path().join("sub").exists());
    assert_eq!(read(staged.path(), "looptier_new.go"), "crate code");
}

#[test]
fn the_crate_overlay_holds_both_module_files_and_no_upstream_name() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let overlay = manifest.join("go");
    let submodule = manifest.join("../../third_party/libtailscale");
    for name in MODULE_FILES {
        assert!(
            overlay.join(name).is_file(),
            "the overlay of the crate must hold {name}"
        );
    }
    let staged = tempfile::tempdir().expect("the staged folder must exist");
    for entry in std::fs::read_dir(&submodule).expect("the submodule must be checked out") {
        let entry = entry.expect("a submodule entry must read");
        if entry.path().is_file() {
            std::fs::copy(entry.path(), staged.path().join(entry.file_name()))
                .expect("a submodule file must copy");
        }
    }
    assert_eq!(copy_overlay(&overlay, staged.path()), Ok(()));
}
