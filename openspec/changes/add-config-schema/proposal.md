# Proposal: add-config-schema

## Why

Every subsystem depends on loading and validating configuration. This change establishes the JSON config schemas (leaf and hub), the `egregore -c <file>` invocation, role inference, and the leaf launcher - replacing wraith's binary-embedded encrypted config with plain files (docs/FEATURES.md section 15, docs/ARCHITECTURE.md section 15).

## What Changes

- Capability `config` is ADDED: JSON schemas, strict validation, file permission enforcement, role inference, launcher supervision, and the supporting CLI (`--check`, `hash-password`).

Parity impact (FEATURES.md): section 1 "Configuration" - modernized, not parity; section 15 disposition rows for binary-embedded config and multi-bot-per-binary.

Security impact (ARCHITECTURE.md section 10): plaintext secrets (`privkey`, `master_password`) are permitted only in `0600` files, enforced at startup; public-key material in `privkey` is rejected; root execution refused; `uid`/`username` mismatch refused (wraith `ERR_WRONGUID` parity).

Reliability impact: malformed config is a clean startup failure with actionable errors - never a panic (CONTRIBUTOR.md).

Depends on: none (first change).

## Impact

- Specs: `config/spec.md` (ADDED)
- Code: `src/main.rs`, `crates/egregore-core` (config module)
- Docs: none (FEATURES/ARCHITECTURE already updated)

