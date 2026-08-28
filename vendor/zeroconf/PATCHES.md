# Patches applied to zeroconf 0.18.0

This fork vendors zeroconf 0.18.0 with the patches listed below. A
re-vendor must re-apply each one.

## Cargo.toml: avahi-sys target gate

Changed the `avahi-sys` dependency target from `cfg(unix)` to
`cfg(all(unix, not(target_vendor = "apple")))`. The upstream gate compiled
avahi-sys on macOS, where only bonjour-sys is used. The patched gate
restricts avahi-sys to non-Apple Unix targets.

## src/ffi/c_str.rs: Cow conversion

`raw_to_str` and `to_str` return `Cow<str>` instead of leaking an owned
`String` on the non-UTF-8 path. `copy_raw` uses
`to_string_lossy().into_owned()` instead of inheriting the upstream
`.expect(...)` from `raw_to_str`, so it no longer aborts on non-UTF-8
input. The `# Safety` section on `raw_to_str` documents that the returned
`Cow` may borrow from the input pointer.

## src/service.rs: TMdnsService trait signature

`TMdnsService::name()` returns `Option<Cow<'_, str>>` instead of
`Option<&str>` to accommodate the lossy conversion.

## Avahi call sites

The following files use the patched `raw_to_str` or `copy_raw`:
- src/avahi/client.rs
- src/avahi/string_list.rs
- src/avahi/browser.rs
- src/avahi/avahi_util.rs
- src/avahi/service.rs

## Bonjour call sites

The following files use the patched `raw_to_str`, `copy_raw`, or `to_str`:
- src/bonjour/browser.rs
- src/bonjour/service.rs
- src/bonjour/txt_record.rs
