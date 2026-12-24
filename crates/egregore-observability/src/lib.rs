//! Structured telemetry (openspec change `add-observability`;
//! FEATURES §14, ARCHITECTURE §12): wraith-parity console classes,
//! non-blocking logging with duplicate suppression and secret
//! redaction, traffic accounting with 03:00 rollover, a Prometheus
//! metrics registry, a DNS cache with flush, a timer inventory, and
//! `lo`/`ts` log-forwarding helpers.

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

pub mod classes;
pub mod dns;
pub mod lo;
pub mod logger;
pub mod metrics;
pub mod redact;
pub mod timers;
pub mod traffic;
