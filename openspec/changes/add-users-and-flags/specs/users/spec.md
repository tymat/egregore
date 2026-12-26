# users Specification

## ADDED Requirements

### Requirement: Nickname-agnostic identity
Each user SHALL have a unique, case-normalized e-mail as login identity, a handle (<=30 chars) as canonical internal identifier (admin-renameable net-wide), and a user-managed list of registered nicks. Changing nicks SHALL NOT affect flags, notes, or history.

### Requirement: Flag model with implications
Global flags SHALL use the wraith letters (`a n m o i j p O d k q v x w`) with enforced implications `a->n->m->o` and `i->j`. Grant operations SHALL reject combinations that violate sanity rules; no user action may grant privileges equal to or above the actor's own except for admins/owners.

#### Scenario: master grants contradictory flags
- **WHEN** a grant would set `d` (never-op) and `O` (auto-op) together
- **THEN** the grant is rejected with an explanatory error

### Requirement: Bot flags and hub levels
Bot records SHALL carry flags `c B u r l y f` and a hub level (999 = leaf). Bots without channel-op bot access SHALL be refused as link peers.

### Requirement: Per-channel flags and private channels
Per-(user, channel) flags SHALL support `d k o q v x w` (plus `O m n`). Users without channel op on a `+private` channel SHALL NOT see its existence, settings, or membership.

### Requirement: Hostmask and CIDR matching
Recognition SHALL use wildcard hostmasks with CIDR support (`*!*@10.0.0.0/8`, same-family enforced), best-match scoring, and comma-to-`?` normalization. Matching SHALL be a total function - no input can crash it (fuzz-verified).

#### Scenario: CIDR hostmask match
- **WHEN** a user has mask `*!*@192.0.2.0/24` and connects from `192.0.2.55`
- **THEN** the mask matches and the record is recognized

### Requirement: Notes
Users SHALL exchange notes routed `user@bot` across the net (450-char cap, `via <chan>` addressing, delivery to online sessions, expiry and listing).

### Requirement: Deflag automation
Abuse events (bad cookie, manual op, mass deop/op, revenge triggers) SHALL automatically strip flags per the channel's configured policy (`ignore/deop/kick/delete/react`).

### Requirement: Identity switch
`su` SHALL require the target user's password unless performed by an admin/owner, and SHALL NOT nest.

### Requirement: Permanent master admin
The master admin bootstrapped from hub config SHALL be permanent and undeletable, and SHALL NOT be reducible below owner flags.

### Requirement: Level-based visibility
Lower-privileged users SHALL NOT view or act on user records of a higher level (wraith whois-restriction parity).

