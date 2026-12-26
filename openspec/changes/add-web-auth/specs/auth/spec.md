# auth Specification

## ADDED Requirements

### Requirement: E-mail password login
Users SHALL log in with e-mail + Argon2id password. Login failures for unknown accounts and wrong passwords SHALL be indistinguishable to the client. Argon2id verification SHALL run off the async workers so concurrent requests are never blocked.

### Requirement: Bootstrap master admin
The hub SHALL materialize the master admin from config (`admin_email` plus exactly one of `master_password`/`master_password_hash`) before serving any request, as a permanent undeletable owner.

#### Scenario: fresh hub first login
- **WHEN** the hub starts with an empty state and the admin config present
- **THEN** `admin_email` + the configured password authenticates successfully

### Requirement: Session management
Sessions SHALL be opaque 256-bit server-side tokens in `Secure; HttpOnly; SameSite=Strict` cookies with 60-minute idle and 24-hour absolute expiry. Sensitive operations SHALL require re-auth after idle expiry even with a valid session.

### Requirement: Rate limiting and lockout
Login SHALL be rate-limited per source IP and per account; sustained failures SHALL lock the account with an audit entry (parity: wraith's 60-minute bad-password ignore).

### Requirement: Password lifecycle
Password changes SHALL enforce policy; generated passwords SHALL be available. Resets SHALL be initiated by the master admin, owners/ masters, or channel operators (scoped), producing a one-time temporary password displayed exactly once. No e-mail/SMTP dependency SHALL exist.

### Requirement: API tokens
REST API tokens SHALL authenticate scripts under the same RBAC as sessions and SHALL be revocable per account.

### Requirement: IRC challenge-response auth
IRC users SHALL authenticate via `auth?` discovery, `auth <password>` (hostmask-matched), and `+auth <hmac>` where the response is HMAC-SHA256(per-account IRC secret, challenge). Sessions SHALL expire after 60 seconds idle; a bad response SHALL trigger a long ignore of the source hostmask.

#### Scenario: challenge replay
- **WHEN** the same `+auth` response is replayed for a different challenge
- **THEN** authentication fails and the hostmask is ignored

### Requirement: Auth audit
Every login, lockout, password change, reset, and token operation SHALL produce an audit entry (actor, action, target, timestamp, source).

