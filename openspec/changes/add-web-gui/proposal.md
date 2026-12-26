# Proposal: add-web-gui

## Why

The web management plane is the replacement for the telnet partyline: all administration, the live console, delegated channel management, and the enrollment wizard (docs/FEATURES.md section 4, section 11; ARCHITECTURE section 8.4).

## What Changes

- Capability `web-ui` is ADDED: TLS serving, RBAC-gated pages and REST API, WebSocket console, delegated channel administration, self-service profile, enrollment wizard, metrics endpoint.

Parity impact (FEATURES.md): section 4 + section 11 - partyline/console-flag semantics parity; management delivery modernized; section 12 command-surface mapping.

Security impact: TLS 1.3 only, no plaintext listener; CSP/HSTS/no- framing; delegated grants cannot exceed the grantor's own channel flags; every mutation audited.

Reliability impact: WebSocket backpressure with console-flag filtered drops; template rendering is compile-time (askama) - no runtime parse panics.

Depends on: add-web-auth, add-state-store, add-users-and-flags, add-tandem-protocol.

## Impact

- Specs: `web-ui/spec.md` (ADDED)
- Code: `crates/egregore-web`

