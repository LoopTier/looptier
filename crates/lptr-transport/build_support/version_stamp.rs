//! The version stamp of the embedded Tailscale node.
//!
//! The Tailscale package `tailscale.com/version` reads two link-time
//! variables, `longStamp` and `shortStamp`. A build that sets neither
//! reports a version that ends in `-ERR-BuildInfo`, because the archive
//! build carries no module build info.
//!
//! The build script includes this file. The integration test
//! `tests/version_stamp.rs` includes it too, so the parse rules have a
//! test of their own.

/// The module path of the Tailscale requirement in a go.mod file.
const TAILSCALE_MODULE: &str = "tailscale.com";

/// Return the version of the `tailscale.com` requirement in a go.mod text.
///
/// The function reads a single-line `require` directive and a
/// `require ( ... )` block. It ignores line comments and the quotes of
/// a quoted path or version. It returns the
/// version without the leading `v`, for example `1.94.1`. It returns
/// `None` when the text holds no such requirement, or when the version
/// does not start with `v`.
pub fn tailscale_version(go_mod: &str) -> Option<&str> {
    let mut in_block = false;
    for line in go_mod.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        let spec = if in_block {
            if line == ")" {
                in_block = false;
                continue;
            }
            line
        } else {
            let Some(rest) = line.strip_prefix("require") else {
                continue;
            };
            // A word such as `requirex` is not the directive.
            if !rest.starts_with(|c: char| c.is_whitespace() || c == '(') {
                continue;
            }
            let rest = rest.trim_start();
            if rest == "(" {
                in_block = true;
                continue;
            }
            rest
        };
        let mut words = spec.split_whitespace();
        let (Some(path), Some(version)) = (words.next(), words.next()) else {
            continue;
        };
        if path.trim_matches('"') != TAILSCALE_MODULE {
            continue;
        }
        return version
            .trim_matches('"')
            .strip_prefix('v')
            .filter(|v| !v.is_empty());
    }
    None
}

/// Return the Go linker flags that stamp the Tailscale version.
///
/// The long stamp carries the suffix `-looptier`, so a peer can tell
/// the embedded node from a stock Tailscale client. The short stamp is
/// the plain version.
pub fn stamp_ldflags(version: &str) -> String {
    format!(
        "-X {TAILSCALE_MODULE}/version.longStamp={version}-looptier \
         -X {TAILSCALE_MODULE}/version.shortStamp={version}"
    )
}
