//! The parse rules of the Tailscale version stamp of the build script.
//!
//! The build script reads the version of the `tailscale.com` requirement
//! from the go.mod file of this crate. These tests run the same file
//! against go.mod texts and against that go.mod file. One test reads the
//! stamp in the built archive.

#[path = "../build_support/version_stamp.rs"]
mod version_stamp;

use version_stamp::{NotARelease, stable_release, stamp_ldflags, tailscale_version};

/// The Tailscale release of the archive.
///
/// A move of the release changes this value together with the go.mod
/// file of this crate.
const RELEASE: &str = "1.106.3";

/// The text of the go.mod file of this crate.
fn crate_go_mod() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("go/go.mod");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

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
fn a_comment_after_the_block_start_keeps_the_block() {
    // The comment strip runs before the block check. Without it the
    // line `require ( // note` opens no block.
    let go_mod = "require ( // note\n\ttailscale.com v1.0.0\n)\n";
    assert_eq!(tailscale_version(go_mod), Some("1.0.0"));
}

#[test]
fn a_require_word_without_a_space_is_no_directive() {
    // The directive needs a space or a parenthesis after `require`.
    assert_eq!(tailscale_version("requiretailscale.com v1.0.0\n"), None);
}

#[test]
fn crate_go_mod_names_the_release() {
    let go_mod = crate_go_mod();
    let version = tailscale_version(&go_mod);
    assert_eq!(
        version,
        Some(RELEASE),
        "the go.mod file of the crate must require tailscale.com v{RELEASE}"
    );
    assert_eq!(stable_release(RELEASE), Ok(()));
}

/// The archive that the build script made holds the stamp of the
/// release.
///
/// The Go linker ignores `-X` for an unknown symbol without an error.
/// This test therefore reads the stamp in the archive itself. The long
/// stamp is the release with the suffix `-looptier`.
#[cfg(feature = "net-tailscale")]
#[test]
fn the_archive_stamp_names_the_release() {
    let version = tailscale_version(&crate_go_mod())
        .expect("the go.mod file of the crate must require tailscale.com")
        .to_string();
    assert_eq!(version, RELEASE);
    assert_eq!(
        stable_release(&version),
        Ok(()),
        "the stamp {version} must be a stable release"
    );
    let archive = std::path::Path::new(env!("OUT_DIR")).join("libtailscale.a");
    let bytes =
        std::fs::read(&archive).unwrap_or_else(|e| panic!("read {}: {e}", archive.display()));
    let needle = format!("{version}-looptier");
    let count = bytes
        .windows(needle.len())
        .filter(|w| *w == needle.as_bytes())
        .count();
    assert_eq!(
        count,
        1,
        "the archive {} must hold the long stamp `{needle}` once",
        archive.display()
    );
}

#[test]
fn an_odd_minor_number_is_refused() {
    assert_eq!(stable_release("1.107.0"), Err(NotARelease::OddMinor));
    assert_eq!(stable_release("1.105.2"), Err(NotARelease::OddMinor));
    assert_eq!(stable_release("1.9.0"), Err(NotARelease::OddMinor));
    // An even minor number is a stable release.
    assert_eq!(stable_release("1.106.3"), Ok(()));
    assert_eq!(stable_release("1.10.0"), Ok(()));
    assert_eq!(stable_release("1.94.1"), Ok(()));
}

#[test]
fn a_pre_release_part_is_refused() {
    // The requirement of the newest Tailcat commit: odd minor and a
    // pre-release part. The pre-release check comes first.
    assert_eq!(
        stable_release("1.107.0-pre.0.20261201224323-cd4f62139953"),
        Err(NotARelease::PreRelease)
    );
    assert_eq!(stable_release("1.106.3-pre"), Err(NotARelease::PreRelease));
    assert_eq!(stable_release("1.106.3+meta"), Err(NotARelease::PreRelease));
}

#[test]
fn a_version_that_is_not_three_numbers_is_refused() {
    for version in [
        "",
        "1.106",
        "1.106.3.1",
        "v1.106.3",
        "1.1a6.3",
        "1..3",
        "-pre",
    ] {
        assert_eq!(
            stable_release(version),
            Err(NotARelease::Malformed),
            "{version:?} is no release"
        );
    }
}
