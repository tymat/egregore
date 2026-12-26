# Proposal: add-users-and-flags

## Why

Users, flags, and hostmask matching are the access-control substrate for everything else (IRC recognition, web RBAC, console rights). This change adds the user model with the e-mail identity split (docs/FEATURES.md section 10, docs/ARCHITECTURE.md section 9.1).

## What Changes

- Capability `users` is ADDED: UserRecord model, flag letters and implication rules, bot flags/hub levels, per-channel flags, hostmask and CIDR matching, notes, groups, deflag automation, and `su`.

Parity impact (FEATURES.md): section 10 - flag letters, per-channel flags, hostmasks/CIDR, notes, cmdpass, deflag, su are parity; identity model (e-mail login, registered nicks) is modernized.

Security impact: flag implications enforced on grant (no self-escalation paths); permanent master admin undeletable; private channel isolation.

Reliability impact: matching and parsing are total functions; fuzzed mask matcher.

Depends on: add-state-store.

## Impact

- Specs: `users/spec.md` (ADDED)
- Code: `crates/egregore-store` (records), `crates/egregore-core` (matching)

