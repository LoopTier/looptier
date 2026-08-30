//! Handlers for `lptr service run` and `lptr service status`.

// The service run logic lives in main.rs because it owns the process
// lifecycle (signal handlers, runtime, TCP listener). This module holds
// only the formatting for `service status`.
