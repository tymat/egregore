# Proposal: add-irc-client

## Why

Leaves need the IRC runtime: connection management, capability negotiation, and the output scheduler that keeps bots from flooding themselves off (docs/FEATURES.md section 5; ARCHITECTURE section 8.5).

## What Changes

- Capability `irc` is ADDED: server pools, `004`/`005` negotiation, five-queue output scheduler with penalty math, connect-burst handling, nick management (jupenick/rotate/regain), stoned-server detection, WHOX enumeration, untrusted-line posture.

Parity impact (FEATURES.md): section 5 - full parity except pool declaration moves to JSON config with per-entry TLS (four-list split collapsed); CTCP cloaking (section 6) is the separate `add-ctcp-cloaking` change.

Security impact: every IRC line is untrusted - capped, validated, per-line error isolation; no line can crash the client.

Reliability impact: reconnect/backoff rotation; stoned detection; scheduler prevents self-flooding.

Depends on: add-config-schema.

## Impact

- Specs: `irc/spec.md` (ADDED)
- Code: `crates/egregore-irc`

