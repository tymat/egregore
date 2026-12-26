# Proposal: add-fleet-updates

## Why

"One command updates the botnet" - wraith's signature operational feature, rebuilt on signed artifacts over the SSH update subsystem (docs/FEATURES.md section 14; ARCHITECTURE section 11).

## What Changes

- Capability `updates` is ADDED: Ed25519-signed artifact distribution, hub-side deploy orchestration, leaf-side verification and atomic self-replace, rollback, version matrix.

Parity impact (FEATURES.md): section 14 fleet updates - parity of capability; unsigned DCC push replaced by signed transfers (section 15 disposition).

Security impact: detached Ed25519 signatures verified on BOTH hub and leaf against a pinned release key; hub compromise != code execution on leaves; failed verification leaves the running version untouched.

Reliability impact: atomic rename-based self-replace; any step failing keeps the current binary running; partial fleets visible.

Depends on: add-ssh-botnet-transport, add-web-gui (deploy surface).

## Impact

- Specs: `updates/spec.md` (ADDED)
- Code: `crates/egregore-updates`

