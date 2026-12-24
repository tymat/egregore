//! Egregore web management plane (docs/ARCHITECTURE.md §8.4).
//!
//! `auth` holds the pure auth core (sessions, rate limiting, lockout,
//! password lifecycle, API tokens, the IRC challenge-response state
//! machine); `http` is the axum router + TLS listener; templates
//! render the askama HTML surfaces.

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

pub mod auth;
pub mod fleet;
pub mod http;
pub mod irc_auth;
pub mod mgmt;
pub mod templates;
