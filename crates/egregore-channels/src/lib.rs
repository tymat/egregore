//! Egregore channel engine (docs/ARCHITECTURE.md §8.6): the wraith
//! channel flag/setting model, mask management, flood protection,
//! auto-limiter, and mode enforcement over the IRC client's events.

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

pub mod bantype;
pub mod coordination;
pub mod engine;
pub mod flags;
pub mod flood;
pub mod limit;
pub mod masks;
pub mod settings;
