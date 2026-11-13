//! The parse rules of the Tailscale version stamp of the build script.
//!
//! The build script reads the version of the `tailscale.com` requirement
//! from the go.mod file of the submodule. These tests run the same file
//! against go.mod texts, and against the go.mod file of the submodule.

#[path = "../build_support/version_stamp.rs"]
mod version_stamp;

use version_stamp::{stamp_ldflags, tailscale_version};

#[test]
fn single_line_requirement_gives_the_version() {
    let go_mod = "module example\n\ngo 1.25.5\n\nrequire tailscale.com v1.94.1\n";
    assert_eq!(tailscale_version(go_mod), Some("1.94.1"));
}

#[test]
fn block_requirement_gives_the_version() {
    let go_mod = "module example\n\nrequire (\n\
                  \tfilippo.io/edwards25519 v1.1.0 // indirect\n\
                  \ttailscale.com v1.96.0 // indirect\n\
                  )\n";
    assert_eq!(tailscale_version(go_mod), Some("1.96.0"));
}

#[test]
fn quoted_requirement_gives_the_version() {
    let go_mod = "require \"tailscale.com\" \"v1.94.1\"\n";
    assert_eq!(tailscale_version(go_mod), Some("1.94.1"));
}

#[test]
fn sub_module_and_other_lines_give_no_version() {
    // A module under the same path prefix is not the Tailscale module.
    // A replace line and a commented requirement are not requirements.
    let go_mod = "module example\n\
                  require tailscale.com/client v1.1.0\n\
                  // require tailscale.com v1.2.0\n\
                  replace tailscale.com => ../tailscale\n\
                  requirex tailscale.com v1.3.0\n\
                  require (\n\
                  \tgithub.com/x/y v0.1.0\n\
                  )\n\
                  \ttailscale.com v1.4.0\n";
    assert_eq!(tailscale_version(go_mod), None);
}

#[test]
fn missing_requirement_gives_no_version() {
    assert_eq!(tailscale_version(""), None);
    assert_eq!(tailscale_version("module example\n\ngo 1.25.5\n"), None);
    // A version without the `v` prefix is not a module version.
    assert_eq!(tailscale_version("require tailscale.com 1.94.1\n"), None);
}

#[test]
fn ldflags_set_both_stamps() {
    assert_eq!(
        stamp_ldflags("1.94.1"),
        "-X tailscale.com/version.longStamp=1.94.1-looptier \
         -X tailscale.com/version.shortStamp=1.94.1"
    );
}

#[test]
fn submodule_go_mod_names_a_tailscale_version() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../third_party/libtailscale/go.mod");
    let go_mod =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let version = tailscale_version(&go_mod);
    assert!(
        version.is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit())),
        "the go.mod file of the submodule must name a tailscale.com version, got {version:?}"
    );
}
