//! Egregore IRC client runtime (docs/ARCHITECTURE.md §8.5): server
//! pool rotation, capability negotiation, the flood-safe output
//! scheduler, nick management, and connection health.
//!
//! `line` holds the total RFC1459 parser + casemapping; `features`
//! the 004/005 negotiation state. The scheduler, nick manager, and
//! connection driver land in this crate as the change proceeds.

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

pub mod client;
pub mod conn;
pub mod ctcp;
pub mod features;
pub mod line;
pub mod nick;
pub mod pool;
pub mod reader;
pub mod scheduler;
pub mod who;
