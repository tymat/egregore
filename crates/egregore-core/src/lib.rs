//! Egregore core domain types shared by every subsystem.
//!
//! This crate is the bottom of the dependency graph: configuration
//! schemas, typed errors, and small helpers that everything else uses.
//! It must never depend on an async runtime or a subsystem crate.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic
    )
)]

pub mod config;
pub mod crypto;
pub mod error;
pub mod mask;
