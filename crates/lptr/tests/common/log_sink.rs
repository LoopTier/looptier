//! A capture of the log of the Services inside the test process.

use std::io::Write;
use std::sync::{Arc, Mutex};

/// A writer that appends every log byte to a shared buffer.
#[derive(Clone)]
#[allow(dead_code)]
pub struct LogSink(Arc<Mutex<Vec<u8>>>);

#[allow(dead_code)]
impl LogSink {
    /// Capture the log of every thread of this test process.
    ///
    /// The runner gives each test its own process, so the global
    /// subscriber reaches this case alone.
    pub fn install() -> Self {
        Self::install_with("info")
    }

    /// Capture the log of every thread of this test process, with the
    /// level directives of `filter`.
    pub fn install_with(filter: &str) -> Self {
        use tracing_subscriber::util::SubscriberInitExt;
        let sink = Self(Arc::new(Mutex::new(Vec::new())));
        let writer = sink.clone();
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish()
            .try_init()
            .expect("the log capture must install");
        sink
    }

    /// The lines of the captured log that hold a text.
    pub fn lines_with(&self, text: &str) -> Vec<String> {
        let bytes = self.0.lock().unwrap_or_else(|held| held.into_inner());
        String::from_utf8_lossy(&bytes)
            .lines()
            .filter(|line| line.contains(text))
            .map(str::to_string)
            .collect()
    }
}

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut out = self.0.lock().unwrap_or_else(|held| held.into_inner());
        out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
