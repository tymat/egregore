# Proposal: add-channel-engine

## Why

The core wraith-parity capability: channel flags/settings, mode enforcement, mask management, and the flood-protection arsenal (docs/FEATURES.md sections 7-8; ARCHITECTURE references wraith irc.mod/ channels.mod).

## What Changes

- Capability `channels` is ADDED: channel records with the full flag/setting surface, mode enforcement, ban/exempt/invite management, flood detection and punishment, auto-limiter, voice/autoop policy, netsplit handling, KNOCK/INVITE, closed-channel enforcement, RBL/DNS resolution, and staggered fleet ops.

Parity impact (FEATURES.md): section 7.1-section 7.3, section 8 - parity throughout (defaults and bounds match wraith).

Security impact: takeover defenses (bitch/botbitch/take/protect), enforcebans, RBL; `chanset *` and `+private` are owner-only.

Reliability impact: hostile MODE/JOIN/KICK floods are handled per-event with degradation, never crashes; per-channel state isolation.

Depends on: add-irc-client, add-users-and-flags, add-tandem-protocol.

## Impact

- Specs: `channels/spec.md` (ADDED)
- Code: `crates/egregore-channels`

