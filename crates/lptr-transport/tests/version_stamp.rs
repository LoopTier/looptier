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

/// The long stamp, the short stamp, and the unstable flag that the node
/// reports.
///
/// The values come from a test export of the archive. The health
/// warning of an unstable build reads the short stamp.
#[cfg(all(feature = "net-tailscale", feature = "tsnet-test-hooks"))]
fn node_version() -> (String, String, bool) {
    use std::ffi::CStr;
    use std::os::raw::{c_char, c_int};

    // The archive of the crate holds the export below.
    use lptr_transport as _;

    // SAFETY: this function is an export of the overlay file
    // `go/looptier_testhooks.go`. It writes at most the given length into
    // each buffer, and one integer through the last pointer.
    unsafe extern "C" {
        fn TsnetTestVersion(
            long_out: *mut c_char,
            long_len: c_int,
            short_out: *mut c_char,
            short_len: c_int,
            unstable_out: *mut c_int,
        ) -> c_int;
    }

    const TEXT: usize = 256;
    let mut long = [0 as c_char; TEXT];
    let mut short = [0 as c_char; TEXT];
    let mut unstable: c_int = -1;
    // SAFETY: both buffers hold TEXT bytes and live past the call. The
    // integer lives past the call.
    let rc = unsafe {
        TsnetTestVersion(
            long.as_mut_ptr(),
            TEXT as c_int,
            short.as_mut_ptr(),
            TEXT as c_int,
            &mut unstable,
        )
    };
    assert_eq!(rc, 0, "the export must write both versions");
    let text = |buf: &[c_char; TEXT]| {
        // SAFETY: the export wrote a NUL byte into each buffer.
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    };
    assert!(
        unstable == 0 || unstable == 1,
        "the export must write the flag: {unstable}"
    );
    (text(&long), text(&short), unstable == 1)
}

/// The archive that the build script made holds the stamp of the
/// release.
///
/// The Go linker ignores `-X` for an unknown symbol without an error.
/// This test therefore reads the stamp in the archive itself. The long
/// stamp is the release with the suffix `-looptier`.
///
/// The long stamp holds the text of the short stamp. A byte search
/// therefore cannot find the short stamp. The test therefore reads both stamps from
/// the node through a test export. The node must report the long stamp,
/// the short stamp of the release, and a stable build.
///
/// Falsification: let `stamp_ldflags` give the short stamp `1.107.0`.
/// The long stamp stays right, and the short stamp assertion goes RED.
#[cfg(all(feature = "net-tailscale", feature = "tsnet-test-hooks"))]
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

    let (long, short, unstable) = node_version();
    assert_eq!(long, needle, "the node reports the long stamp");
    assert_eq!(short, RELEASE, "the node reports the short stamp");
    assert!(!unstable, "the node calls its build stable");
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
