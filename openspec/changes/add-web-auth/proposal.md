# Proposal: add-web-auth

## Why

Human authentication for the management plane and IRC: password-based, e-mail login, Argon2id, with the IRC-side challenge-response flow kept for channel/msg commands (docs/FEATURES.md section 4, section 10; ARCHITECTURE section 8.4, section 10.2).

## What Changes

- Capability `auth` is ADDED: web login, bootstrap master admin, sessions, rate limiting/lockout, password lifecycle, API tokens, IRC challenge-response, and auth audit events.

Parity impact (FEATURES.md): section 4 authentication (modernized - e-mail, Argon2id replaces salted-SHA1); section 10.4 IRC-side auth sessions (parity semantics, HMAC-SHA256 instead of MD5); wraith bad-password 60-minute ignore parity.

Security impact: per-IP and per-account rate limits, lockout with audit, no second factor in core by design, secrets never logged, reset tokens shown once.

Reliability impact: auth failures are per-request errors; Argon2id runs on spawn_blocking so logins can't stall the runtime.

Depends on: add-users-and-flags, add-config-schema.

## Impact

- Specs: `auth/spec.md` (ADDED)
- Code: `crates/egregore-web` (auth module)

