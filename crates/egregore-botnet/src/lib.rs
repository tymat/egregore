//! Egregore tandem/2 botnet protocol (docs/ARCHITECTURE.md §8.2).
//!
//! A line-oriented protocol carried inside the SSH `tandem` channel:
//! UTF-8 lines, one command per newline-terminated line, decimal
//! integers, 8 KiB line cap. Semantics inherit wraith's tandem table;
//! the crypto-negotiation family is deleted (SSH made it redundant).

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

pub mod codec;
pub mod hub;
pub mod leaf;
pub mod session;
