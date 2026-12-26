# Proposal: add-ctcp-cloaking

## Why

Drone realism / anti-fingerprinting: leaves must answer CTCPs like the clients they impersonate, never revealing that they are bots (docs/FEATURES.md section 6; wraith ctcp.mod + responses.txt).

## What Changes

- Capability `ctcp` is ADDED: persona system (script families with random per-start theme selection), the persona-consistent CTCP reply table, anti-dronemon reply prioritization, auto-away cloaking, and per-persona kick/ban reason prefixes for the channel engine.

Parity impact (FEATURES.md): section 6 - parity for cloaking, CTCP replies, and auto-away; CTCP CHAT is dropped (web console replaces it; no leaf listening port). Persona corpus is data-driven so the default fake reply strings can be refreshed without code changes.

Security impact: no reply may leak bot identity - real version, real OS/uname, actual process uptime, or internal state. CTCP floods route through existing flood protections.

Reliability impact: CTCP handling is per-line isolated; malformed CTCPs are dropped, never crash; replies go through the IRC output scheduler (no self-flooding via reply storms).

Depends on: add-irc-client (scheduler, CTCP parse events).

## Impact

- Specs: `ctcp/spec.md` (ADDED)
- Code: `crates/egregore-irc` (ctcp module), persona data corpus

