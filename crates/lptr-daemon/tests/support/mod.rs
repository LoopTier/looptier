//! Test support that stands outside the crates of the workspace.
//!
//! The modules here play the part of a program that embeds the service.
//! They use the public interfaces only. Every test binary that declares
//! this module compiles all of it, so an item that one binary does not
//! use carries an allow attribute.

#![allow(dead_code)]

pub mod external_signer;
pub mod live_link;
pub mod recording_signer;
