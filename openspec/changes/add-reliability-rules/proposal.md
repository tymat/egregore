# Proposal: add-reliability-rules

## Why

The no-panic policy is architectural, not stylistic (CONTRIBUTOR.md, ARCHITECTURE section 13). This change encodes it as enforceable requirements: lint gates, fuzz targets, supervision semantics, graceful shutdown, and timer/backpressure discipline.

## What Changes

- Capability `reliability` is ADDED: CI lint denials, edge-validation rules, supervision and degrade behavior, graceful shutdown, catch-up-free timers, bounded queues.

Parity impact (FEATURES.md): cross-cutting; supersedes nothing - codifies the Prime Directive. (Wraith had no equivalent; its `die`/ `suicide` policies are intentionally not carried.)

Security impact: DoS-resistant-by-construction parsing of all untrusted input (IRC, tandem, HTTP, config, state blobs).

Reliability impact: this *is* the reliability impact.

Depends on: add-config-schema (workspace exists). Applies to all crates.

## Impact

- Specs: `reliability/spec.md` (ADDED)
- Code: workspace Cargo.toml (lints), CI, supervision in `src/main.rs`

