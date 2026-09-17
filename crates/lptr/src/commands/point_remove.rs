//! Handler for `lptr point remove`.

use lptr::i18n::Catalog;

/// Print the report of `point remove`.
///
/// The first line says that the Point is gone. The second line names
/// the two commands that link the Point again, one for each direction.
pub fn print_point_removed(cat: &Catalog) {
    println!("{}", cat.msg_point_removed());
    println!("{}", cat.msg_point_removed_hint());
}
