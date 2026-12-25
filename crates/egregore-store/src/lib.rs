//! Egregore hub-authoritative state (docs/ARCHITECTURE.md §8.3, §9).
//!
//! The state document (users, channels, masks, settings, notes,
//! groups, audit) lives in one serde tree. Only the hub persists it —
//! encrypted at rest (AES-256-GCM, key via HKDF-SHA256 from the
//! configured master secret) with atomic writes and generational
//! backups. Leaves hold in-memory replicas fed by the full sync on
//! link plus runtime share deltas.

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

pub mod actor;
pub mod crypto;
pub mod doc;
pub mod hublock;
pub mod persist;
pub mod share;
pub mod sync;
pub mod users;
