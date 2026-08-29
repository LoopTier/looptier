//! Handler for `lptr point remove`.

use lptr::i18n;

/// Print the result of a successful point removal.
pub fn print_point_removed() {
    println!("{}", i18n::msg_point_removed());
}
