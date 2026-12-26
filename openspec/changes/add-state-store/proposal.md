# Proposal: add-state-store

## Why

The hub is the single authority for users, channels, masks, settings, and audit; leaves hold runtime copies. This change adds the state document, encrypted persistence, and the full/delta replication engine (docs/FEATURES.md section 2, section 14; docs/ARCHITECTURE.md section 8.3, section 9).

## What Changes

- Capability `state` is ADDED: state model, AES-256-GCM persistence with atomic writes and backups, on-link full sync, runtime delta share with replay journals, and single-writer concurrency.

Parity impact (FEATURES.md): section 2 "Hub-authoritative state", section 14 state lifecycle (save/backup/reload parity); wraith share sub-commands carried (`s n k a +h +m cset ...`, `s !`).

Security impact (ARCHITECTURE.md section 10): encryption at rest keyed via HKDF-SHA256 from the configured master secret; export/import gated on that secret; leaves persist nothing but keys/config.

Reliability impact: atomic writes (temp + fsync + rename) so a crash mid-write never corrupts state; previous-generation and daily backups; deserialization failures fall back to backup with alarms.

Depends on: add-config-schema, add-ssh-botnet-transport.

## Impact

- Specs: `state/spec.md` (ADDED)
- Code: `crates/egregore-store`

