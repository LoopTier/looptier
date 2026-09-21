//! The visible form and the column rules of the command output.
//!
//! The rules live in [`lptr::text`]. The message catalog of the
//! library reads the same module, so one rule serves every human line
//! of `lptr`. This module re-exports what a command needs.

pub use lptr::text::{COLUMN_GAP, cut_to, pad_to, visible, visible_one_line, width_of};
