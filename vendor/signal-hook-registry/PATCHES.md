# Patches applied to signal-hook-registry 1.4.8

This fork vendors signal-hook-registry 1.4.8 from crates.io with the patch
listed below. A re-vendor must re-apply it. Drop the copy when upstream
sets the flag itself.

## src/lib.rs: SA_ONSTACK on the install of each handler

`Slot::new` (the non-Windows form) installs the process handler of a
signal with `sigaction`. Upstream sets `SA_RESTART` and `SA_SIGINFO`. The
patch adds `SA_ONSTACK` and keeps the two upstream flags.

The reason: `lptr` links the Go runtime of the embedded tunnel node. The
Go runtime starts when the program loads. Its rule for non-Go code is
that each signal handler must have `SA_ONSTACK`. Without the flag, a
signal can run the handler on a small goroutine stack. The handler then
breaks that stack and the Go heap. The `os/signal` package documentation
of Go states the rule.

Tokio, `tokio::process`, and every other user of this crate install
their handlers through `Slot::new`. With the patch, each such handler has
the flag from its install, so no time window without the flag stays open.
