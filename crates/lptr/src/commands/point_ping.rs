//! Handler for `lptr point ping`.

use lptr::i18n::Catalog;
use lptr_ipc::{PingProbeResult, PingResultReply, PingSummary};
use std::fmt::Write;

/// Print the combined ping result: one line per probe, then the summary.
pub fn print_ping_result(cat: &Catalog, result: &PingResultReply) {
    let text = format_ping_result(cat, result);
    print!("{text}");
}

/// Format the full ping result as a displayable string.
///
/// Each probe produces one line. The summary follows on its own lines.
pub fn format_ping_result(cat: &Catalog, result: &PingResultReply) -> String {
    let mut buf = String::new();
    for probe in &result.probes {
        format_probe(&mut buf, cat, probe);
    }
    format_summary(&mut buf, cat, &result.summary);
    buf
}

/// Format one ping probe result.
fn format_probe(buf: &mut String, cat: &Catalog, probe: &PingProbeResult) {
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
                None => cat.msg_ping_timeout(),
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
///
/// A summary without one answer names the silence of the peer. The
/// command then exits with code 1, and that line says why.
fn format_summary(buf: &mut String, cat: &Catalog, summary: &PingSummary) {
    let _ = writeln!(
        buf,
        "--- {} ---",
        cat.msg_ping_summary_header(summary.sent, summary.received)
    );
    if summary.received == 0 {
        let _ = writeln!(buf, "{}", cat.msg_ping_no_answer());
    }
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
    use lptr_ipc::{PingProbeError, PingProbeResult, PingResultReply, PingSummary};

    /// Render a result with mixed success and timeout probes.
    #[test]
    fn format_mixed_probes() {
        let cat = Catalog::english();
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

        let text = format_ping_result(&cat, &result);

        assert!(text.contains("reply seq=1 time=1.5 ms"), "got: {text}");
        assert!(text.contains("timeout seq=2: timeout"), "got: {text}");
        assert!(text.contains("reply seq=3 time=2.3 ms"), "got: {text}");
        assert!(text.contains("timeout seq=4: timeout"), "got: {text}");
        assert!(text.contains("4 probes sent, 2 received"), "got: {text}");
        assert!(text.contains("min=1.5 ms"), "got: {text}");
        assert!(text.contains("avg=1.9 ms"), "got: {text}");
        assert!(text.contains("max=2.3 ms"), "got: {text}");
    }

    /// Render a result with all probes timed out (no rtt summary).
    #[test]
    fn format_all_timeout() {
        let cat = Catalog::english();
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

        let text = format_ping_result(&cat, &result);
        assert!(text.contains("timeout seq=1"), "got: {text}");
        assert!(text.contains("1 probes sent, 0 received"), "got: {text}");
        assert!(!text.contains("min="), "got: {text}");
    }

    /// ConnectionFailed error renders through the catalog.
    #[test]
    fn format_connection_failed() {
        let cat = Catalog::english();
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

        let text = format_ping_result(&cat, &result);
        assert!(
            text.contains("connection to the peer failed"),
            "got: {text}"
        );
    }
}
