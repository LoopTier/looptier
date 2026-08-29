//! Handler for `lptr point ping`.

use lptr::i18n::{self, MessageCatalog};
use lptr_ipc::{PingProbeResult, PingResultReply, PingSummary};
use std::fmt::Write;

/// Print the combined ping result: one line per probe, then the summary.
///
/// Uses the English catalog.
pub fn print_ping_result(result: &PingResultReply) {
    let text = format_ping_result(i18n::english(), result);
    print!("{text}");
}

/// Format the full ping result as a displayable string.
///
/// Each probe produces one line. The summary follows on its own lines.
/// The caller supplies the catalog so that the function is safe for
/// concurrent use without a global lock.
pub fn format_ping_result(cat: &dyn MessageCatalog, result: &PingResultReply) -> String {
    let mut buf = String::new();
    for probe in &result.probes {
        format_probe(&mut buf, cat, probe);
    }
    format_summary(&mut buf, cat, &result.summary);
    buf
}

/// Format one ping probe result.
fn format_probe(buf: &mut String, cat: &dyn MessageCatalog, probe: &PingProbeResult) {
    match probe.rtt_us {
        Some(rtt) => {
            let ms = rtt as f64 / 1000.0;
            let _ = writeln!(
                buf,
                "{} seq={} time={:.1} ms",
                cat.msg_ping_reply(),
                probe.seq,
                ms
            );
        }
        None => {
            let err_text = match &probe.error {
                Some(e) => cat.render_ping_probe_error(e),
                None => cat.msg_ping_timeout().to_string(),
            };
            let _ = writeln!(
                buf,
                "{} seq={}: {err_text}",
                cat.msg_ping_timeout(),
                probe.seq
            );
        }
    }
}

/// Format the ping summary after all probes complete.
fn format_summary(buf: &mut String, cat: &dyn MessageCatalog, summary: &PingSummary) {
    let _ = writeln!(
        buf,
        "--- {} ---",
        cat.msg_ping_summary_header(summary.sent, summary.received)
    );
    if let (Some(min), Some(avg), Some(max)) = (summary.min_us, summary.avg_us, summary.max_us) {
        let min_ms = min as f64 / 1000.0;
        let avg_ms = avg as f64 / 1000.0;
        let max_ms = max as f64 / 1000.0;
        let _ = writeln!(
            buf,
            "{} min={:.1} ms avg={:.1} ms max={:.1} ms",
            cat.msg_ping_rtt_label(),
            min_ms,
            avg_ms,
            max_ms,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_ipc::{PathInfo, PathsResult};
    use lptr_ipc::{PingProbeError, PingProbeResult, PingResultReply, PingSummary};

    /// Render a result with mixed success and timeout probes.
    #[test]
    fn format_mixed_probes() {
        let result = PingResultReply {
            probes: vec![
                PingProbeResult {
                    seq: 1,
                    rtt_us: Some(1500),
                    error: None,
                },
                PingProbeResult {
                    seq: 2,
                    rtt_us: None,
                    error: Some(PingProbeError::Timeout),
                },
                PingProbeResult {
                    seq: 3,
                    rtt_us: Some(2300),
                    error: None,
                },
                PingProbeResult {
                    seq: 4,
                    rtt_us: None,
                    error: None,
                },
            ],
            summary: PingSummary {
                sent: 4,
                received: 2,
                min_us: Some(1500),
                avg_us: Some(1900),
                max_us: Some(2300),
            },
        };

        let text = format_ping_result(i18n::english(), &result);

        // Per-probe lines.
        assert!(text.contains("reply seq=1 time=1.5 ms"), "got: {text}");
        assert!(text.contains("timeout seq=2: timeout"), "got: {text}");
        assert!(text.contains("reply seq=3 time=2.3 ms"), "got: {text}");
        assert!(text.contains("timeout seq=4: timeout"), "got: {text}");

        // Summary.
        assert!(text.contains("4 probes sent, 2 received"), "got: {text}");
        assert!(text.contains("min=1.5 ms"), "got: {text}");
        assert!(text.contains("avg=1.9 ms"), "got: {text}");
        assert!(text.contains("max=2.3 ms"), "got: {text}");
    }

    /// Render a result with all probes timed out (no rtt summary).
    #[test]
    fn format_all_timeout() {
        let result = PingResultReply {
            probes: vec![PingProbeResult {
                seq: 1,
                rtt_us: None,
                error: Some(PingProbeError::Timeout),
            }],
            summary: PingSummary {
                sent: 1,
                received: 0,
                min_us: None,
                avg_us: None,
                max_us: None,
            },
        };

        let text = format_ping_result(i18n::english(), &result);
        assert!(text.contains("timeout seq=1"), "got: {text}");
        assert!(text.contains("1 probes sent, 0 received"), "got: {text}");
        // No rtt line when all probes timed out.
        assert!(!text.contains("min="), "got: {text}");
    }

    /// ConnectionFailed error renders through the catalog.
    #[test]
    fn format_connection_failed() {
        let result = PingResultReply {
            probes: vec![PingProbeResult {
                seq: 1,
                rtt_us: None,
                error: Some(PingProbeError::ConnectionFailed),
            }],
            summary: PingSummary {
                sent: 1,
                received: 0,
                min_us: None,
                avg_us: None,
                max_us: None,
            },
        };

        let text = format_ping_result(i18n::english(), &result);
        assert!(
            text.contains("connection to the peer failed"),
            "got: {text}"
        );
    }

    /// The ping and paths formatters emit catalog values, not hard-coded
    /// text. A sentinel catalog replaces every relevant method with a
    /// distinct marker string. The test passes the sentinel as a
    /// parameter. Any hard-coded label would produce the English default
    /// and fail the assertion.
    #[test]
    fn sentinel_catalog_overrides_ping_and_paths_output() {
        use lptr::i18n::MessageCatalog;

        struct Sentinel;
        impl MessageCatalog for Sentinel {
            fn msg_ping_reply(&self) -> &str {
                "S_REPLY"
            }
            fn msg_ping_timeout(&self) -> &str {
                "S_TIMEOUT"
            }
            fn msg_ping_summary_header(&self, sent: u32, received: u32) -> String {
                format!("S_SUMMARY({sent},{received})")
            }
            fn msg_ping_rtt_label(&self) -> &str {
                "S_RTT"
            }
            fn header_network(&self) -> &str {
                "S_NETWORK"
            }
            fn header_address(&self) -> &str {
                "S_ADDRESS"
            }
            fn header_port(&self) -> &str {
                "S_PORT"
            }
            fn header_latency(&self) -> &str {
                "S_LATENCY"
            }
            fn msg_no_paths(&self) -> &str {
                "S_NO_PATHS"
            }
            fn render_ping_probe_error(&self, _err: &lptr_ipc::PingProbeError) -> String {
                "S_PROBE_ERROR".to_string()
            }
        }

        let cat: &dyn MessageCatalog = &Sentinel;

        // -- Ping formatter --
        let ping_result = PingResultReply {
            probes: vec![
                PingProbeResult {
                    seq: 1,
                    rtt_us: Some(1000),
                    error: None,
                },
                PingProbeResult {
                    seq: 2,
                    rtt_us: None,
                    error: Some(PingProbeError::Timeout),
                },
                PingProbeResult {
                    seq: 3,
                    rtt_us: None,
                    error: None,
                },
            ],
            summary: PingSummary {
                sent: 3,
                received: 1,
                min_us: Some(1000),
                avg_us: Some(1000),
                max_us: Some(1000),
            },
        };

        let ping_text = format_ping_result(cat, &ping_result);
        assert!(
            ping_text.contains("S_REPLY"),
            "ping success line must use catalog: {ping_text}"
        );
        assert!(
            ping_text.contains("S_TIMEOUT"),
            "ping timeout label must use catalog: {ping_text}"
        );
        assert!(
            ping_text.contains("S_PROBE_ERROR"),
            "ping error detail must use catalog: {ping_text}"
        );
        assert!(
            ping_text.contains("S_TIMEOUT seq=3: S_TIMEOUT"),
            "bare-timeout line must use the catalog for both label and detail: {ping_text}"
        );
        assert!(
            ping_text.contains("S_SUMMARY(3,1)"),
            "ping summary header must use catalog: {ping_text}"
        );
        assert!(
            ping_text.contains("S_RTT"),
            "ping rtt label must use catalog: {ping_text}"
        );

        // -- Paths formatter (non-empty) --
        let paths_result = PathsResult {
            paths: vec![PathInfo {
                network: "local".to_string(),
                address: "192.168.1.1".to_string(),
                port: 47100,
                latency_us: Some(500),
                active: true,
            }],
        };

        let paths_text = crate::commands::point_paths::format_paths(cat, &paths_result);
        assert!(
            paths_text.contains("S_NETWORK"),
            "paths network header must use catalog: {paths_text}"
        );
        assert!(
            paths_text.contains("S_ADDRESS"),
            "paths address header must use catalog: {paths_text}"
        );
        assert!(
            paths_text.contains("S_PORT"),
            "paths port header must use catalog: {paths_text}"
        );
        assert!(
            paths_text.contains("S_LATENCY"),
            "paths latency header must use catalog: {paths_text}"
        );

        // -- Paths formatter (empty) --
        let empty_paths = PathsResult { paths: vec![] };
        let empty_text = crate::commands::point_paths::format_paths(cat, &empty_paths);
        assert!(
            empty_text.contains("S_NO_PATHS"),
            "empty paths must use catalog: {empty_text}"
        );
    }
}
