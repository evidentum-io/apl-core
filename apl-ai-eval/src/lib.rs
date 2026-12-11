//! AI-Eval profile for APL Protocol — reference implementation of `APL/AI-Eval v1.0`.
//!
//! The normative text of the protocol is published at
//! <https://apl-protocol.org/protocol> and <https://apl-protocol.org/data-structures>;
//! the documentation of this crate describes the behavior of this implementation.

#![deny(unsafe_code)]

pub mod bridge;
pub mod claim;
pub mod diagnostics;
pub mod frame;
pub mod profile;
pub mod register;

pub use profile::AiEvalProfile;
pub use register::register;

/// Compiles and runs the README snippets as doctests.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
