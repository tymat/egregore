//! Signed fleet updates (openspec change `add-fleet-updates`;
//! FEATURES §14, ARCHITECTURE §11): Ed25519-signed artifacts
//! verified on both hub and leaf, atomic self-replacement with
//! rollback. Distribution rides the `egregore-update@egregore` SSH
//! subsystem (hub deploy orchestration wired in the runtime).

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

pub mod artifact;
pub mod install;
pub mod wire;
