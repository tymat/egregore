# web-ui Specification

## ADDED Requirements

### Requirement: TLS-only serving
The web plane SHALL serve TLS 1.3 (1.2 disabled) with no plaintext listener. Certificate material SHALL come from `web_tls` (fullchain PEM + key, `0600` enforced) with hot-reload on renewal; absent config, a self-signed certificate is generated on first start and flagged in the UI until replaced.

### Requirement: RBAC enforcement
Every page, form, and API route SHALL be gated by the flag system (global `a n m o i j p` + per-channel flags). Users SHALL NOT see or act on higher-level records; `+private` channels SHALL be invisible to non-channel-ops.

#### Scenario: operator accesses admin page
- **WHEN** a user without `a`/`n` requests an admin-only route
- **THEN** the request is refused and audited

### Requirement: Delegated channel administration
A channel operator (per-channel `+o`) SHALL, only within channels they op: view the channel and users, add users (create a scoped account or grant an existing one), grant per-channel flags not exceeding their own, and manage voice assignments. They SHALL NOT grant global flags, touch other channels, or escalate themselves. No open self-registration SHALL exist.

#### Scenario: delegation ceiling
- **WHEN** a channel op attempts to grant `+o` on their channel to a user
- **THEN** the grant succeeds only if the grantor holds `+o` there; granting any global flag fails

### Requirement: Self-service profile
Logged-in users SHALL manage their own password, registered nicks, and hostmasks (wraith self-add sanity rules, CIDR allowed, per-account mask cap), all audited.

### Requirement: WebSocket console
The console SHALL provide partyline parity: console channels (0 = main, numbered shared, `*` local), per-user console flag masks using the wraith letters, away/idle/nick semantics, cross-net chat relay, note delivery, and motd - filtered by each user's console flags.

### Requirement: REST API
`/api/v1` SHALL mirror every mutating operation with token auth, including fleet commands with wraith `botcmd` targeting semantics (exact bot, `*` all, `?` random leaf, `%group`) and a blocklist of dangerous commands requiring explicit opt-in.

### Requirement: Enrollment wizard
The wizard SHALL generate leaf keypairs, emit complete leaf configs with the hub host key populated, append public keys to `authorized_keys`, and create the bot user record - leaving only file distribution to the operator.

### Requirement: Audit and observability surfaces
Every management mutation SHALL be audited. The UI SHALL expose botnet views (bots/downbots/tree/lag/versions), traffic statistics, and a flag-gated metrics endpoint.

