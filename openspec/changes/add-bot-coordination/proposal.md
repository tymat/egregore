# Proposal: add-bot-coordination

## Why

What makes a botnet more than copies of one bot: role division, op cookies, get-in assistance, coordinated mass modes, and takeover defense (docs/FEATURES.md section 9; wraith irc.mod coordination).

## What Changes

- Capability `coordination` is ADDED: role assignment, HMAC op cookies, `gi` op/invite/key requests with anti-hijack verification, `mr` mass-mode fan-out, mass-deop/mass-op/manual-op defenses, `kl` escalation, fight-threshold response.

Parity impact (FEATURES.md): section 9 - parity; cookie primitive upgraded from AES/MD5 construction to HMAC-SHA256 with identical wire shape (`MODE +o... -b <cookie>`) and semantics (3900s slack, replay counters, per-nick hash chars).

Security impact: op cookies are the anti-hijack core - replay protection, per-bot monotonic counters cleared on link; `gi` verification compares a random member's nick+userhost across bots.

Reliability impact: coordination failures degrade to single-bot behavior, never to crashes.

Depends on: add-channel-engine, add-tandem-protocol.

## Impact

- Specs: `coordination/spec.md` (ADDED)
- Code: `crates/egregore-channels` (coordination module)

