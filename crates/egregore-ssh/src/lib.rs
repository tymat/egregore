//! Egregore SSH botnet transport (docs/ARCHITECTURE.md §8.1).
//!
//! Hub side: an SSH-2 server with Ed25519-only identities, restricted
//! algorithms, public-key auth against a hot-reloaded authorized_keys
//! file, and the three multiplexed channels (`tandem`, sync, update).
//! Leaf side: an outbound-only client with pinned host keys and ordered
//! hub failover.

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

pub use russh;

pub mod authorized_keys;
pub mod client;
pub mod fingerprint;
pub mod hostkey;
pub mod server;
