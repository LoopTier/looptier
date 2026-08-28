//! Utilities related to c-string handling
//!
//! Patched: `raw_to_str` and `to_str` return `Cow<str>` instead of leaking
//! an owned `String` on the non-UTF-8 path. `copy_raw` uses
//! `to_string_lossy().into_owned()` instead of inheriting the upstream
//! `.expect(...)` from `raw_to_str`, so it no longer aborts on non-UTF-8
//! input. A non-UTF-8 C string now produces a replacement-character string
//! without a memory leak. This prevents both a remote abort and an unbounded
//! leak when a LAN peer publishes a DNS-SD record with a non-UTF-8 instance
//! name.

use libc::c_char;
use std::borrow::Cow;
use std::ffi::{CStr, CString};

/// Helper trait to map to `Option<*const c_char>`.
#[cfg(not(target_os = "linux"))]
pub trait AsCChars {
    /// Maps the type to a `Option<*const c_char>`.
    fn as_c_chars(&self) -> Option<*const c_char>;
}

#[cfg(not(target_os = "linux"))]
impl AsCChars for Option<&CString> {
    fn as_c_chars(&self) -> Option<*const c_char> {
        self.map(|s| s.as_ptr() as *const c_char)
    }
}

/// Converts the specified `*const c_char` to a `Cow<str>` with lossy UTF-8
/// conversion. Valid UTF-8 is borrowed from the original pointer. Invalid
/// UTF-8 bytes are replaced with the Unicode replacement character in an
/// owned `String`.
///
/// # Safety
///
/// * `s` must point to a valid, null-terminated C string, as required by
///   [`CStr::from_ptr()`].
/// * The returned `Cow` may borrow directly from the memory behind `s` on
///   the valid-UTF-8 path. The caller must not let the returned value
///   outlive the buffer that `s` points to. In particular, do not infer
///   the lifetime parameter as `'static` unless the buffer is truly static.
///
/// [`CStr::from_ptr()`]: https://doc.rust-lang.org/std/ffi/struct.CStr.html#method.from_ptr
pub unsafe fn raw_to_str<'a>(s: *const c_char) -> Cow<'a, str> {
    assert_not_null!(s);
    unsafe { CStr::from_ptr(s).to_string_lossy() }
}

/// Copies the specified `*const c_char` into a lossy UTF-8 `String`.
///
/// # Safety
/// This function is unsafe due to a call to the unsafe function [`CStr::from_ptr()`].
pub unsafe fn copy_raw(s: *const c_char) -> String {
    assert_not_null!(s);
    unsafe { CStr::from_ptr(s).to_string_lossy().into_owned() }
}

/// Converts the specified [`CString`] to a `Cow<str>` with lossy UTF-8
/// conversion. Valid UTF-8 is borrowed from the `CString`. Invalid UTF-8
/// bytes are replaced with the Unicode replacement character in an owned
/// `String`.
pub fn to_str(s: &CString) -> Cow<'_, str> {
    s.to_string_lossy()
}

#[cfg(test)]
mod tests {
    use super::*;
    use libc::c_char;
    use std::ptr;

    #[test]
    fn raw_to_str_success() {
        let c_string = c_string!("foo");
        unsafe { assert_eq!(&*raw_to_str(c_string.as_ptr() as *const c_char), "foo") };
    }

    #[test]
    #[should_panic]
    fn raw_to_str_expects_non_null() {
        unsafe { raw_to_str(ptr::null() as *const c_char) };
    }

    #[test]
    fn copy_raw_success() {
        let c_string = c_string!("foo");
        let c_str = c_string.as_ptr() as *const c_char;
        unsafe { assert_eq!(copy_raw(c_str), "foo".to_string()) };
    }

    #[test]
    #[should_panic]
    fn copy_raw_expects_non_null() {
        unsafe { copy_raw(ptr::null() as *const c_char) };
    }

    /// `copy_raw` replaces non-UTF-8 bytes with the Unicode replacement
    /// character instead of panicking.
    #[test]
    fn copy_raw_non_utf8_lossy() {
        // Build a null-terminated C string with bytes 0x80 0x81 that are
        // not valid UTF-8.
        let bytes: &[u8] = &[0x80, 0x81, 0x00];
        let ptr = bytes.as_ptr() as *const c_char;
        let result = unsafe { copy_raw(ptr) };
        // Each invalid byte becomes U+FFFD (replacement character).
        assert_eq!(result, "\u{FFFD}\u{FFFD}");
    }
}
