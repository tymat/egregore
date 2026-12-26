# Tasks: add-web-auth

- [x] Login endpoint: e-mail + Argon2id verify (spawn_blocking); case-normalized e-mail lookup with unique index
- [x] Uniform failure message for unknown-account vs wrong-password (no user enumeration) - plus a dummy Argon2 verify on unknown accounts so latency matches too
- [x] Master admin bootstrap from hub config (`admin_email` + `master_password` XOR `_hash`); permanent owner; verified before any state exists (live: fresh hub first login works)
- [x] Sessions: opaque 256-bit tokens, server-side store (SHA-256 keyed), `Secure; HttpOnly; SameSite=Strict` cookies, idle 60 min / absolute 24 h expiry
- [x] Re-auth gate for sensitive operations (flag changes, key management, fleet commands) after idle timeout (`Session::sensitive_ok`)
- [x] Rate limiting: per-IP and per-account buckets; lockout with audit entries (60-minute lockout parity with wraith's bad-password ignore)
- [x] Password lifecycle: policy checks, generated-password option, admin/channel-op initiated resets producing one-time temp passwords displayed exactly once (no SMTP)
- [x] REST API tokens: issue/revoke per account, scoped by the same RBAC as sessions (hashed in the state document)
- [x] IRC-side auth: `auth?` discovery, `auth <pass>` hostmask-matched, `+auth <hmac>` challenge (HMAC-SHA256 over per-account IRC secret), `unauth`; 60s idle expiry; bad response -> long ignore (wire binding to PRIVMSG lands with add-irc-client)
- [x] Client-side helper scripts for the IRC challenge flow (irssi/weechat) - `docs/irc-auth.md`
- [x] Audit: every login, lockout, reset, token issue recorded (who/what/when/source) in the encrypted state
- [x] Tests: timing-safe comparisons, lockout counters, session expiry boundaries, IRC challenge replay rejection
- [x] Wiring: TLS-only axum server in run_hub (configured cert/key or self-signed fallback, flagged), session/IRC sweeper; live-verified login -> cookie -> session -> logout, uniform failures, lockout, audit persisted

