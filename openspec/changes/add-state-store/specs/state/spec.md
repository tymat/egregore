# state Specification

## ADDED Requirements

### Requirement: Hub-authoritative state document
The state SHALL contain users, bot records, channels and their settings, masks (bans/exempts/invites/ignores), runtime settings, notes, groups, and the audit log, with a schema version. Only the hub persists it; leaves hold an in-memory replica.

### Requirement: Encryption at rest
The persisted state SHALL be encrypted with AES-256-GCM using a data key derived from the configured master secret via HKDF-SHA256. The ciphertext SHALL authenticate the schema version.

#### Scenario: state file exfiltration
- **WHEN** the state file is inspected off-host without the master secret
- **THEN** its contents are not recoverable

### Requirement: Atomic persistence with backups
Writes SHALL use temp-file + fsync + rename. The previous generation SHALL be retained as a `~` backup, plus a daily timestamped rotation (midnight backup parity). A corrupt or unwritable state file SHALL trigger fallback to the newest readable backup with an ERROR alarm - never a crash or silent data loss.

#### Scenario: crash during write
- **WHEN** the process dies mid-persist
- **THEN** the last complete state (or its `~` backup) loads on restart

### Requirement: Full sync on link
On link, the hub SHALL stream the full state over the sync subsystem, terminated by `s !` on the tandem channel. The leaf SHALL validate the schema version, atomically swap its in-memory state, and report readiness before participating in net traffic.

### Requirement: Runtime delta share
Every hub-side mutation SHALL emit the corresponding share delta (`s n`, `s k`, `s a`, `s +h`, `s +m`, `s cset`, ...) to connected leaves, with a per-leaf replay journal: deltas queued while a leaf is mid-resync are flushed after its `s !`, and journal entries expire after 300 seconds.

#### Scenario: change during peer resync
- **WHEN** a user's flags change while leaf B is still receiving its full sync
- **THEN** leaf B receives the delta after its `s !` and converges with leaf A

### Requirement: Delegated mutations
Leaves SHALL NOT mutate shared state except the explicitly delegated per-bot `botset` values, bot OS information, and laston updates flowing hub-ward.

### Requirement: Single-writer concurrency
All mutations SHALL pass through one state-owning actor; readers access immutable snapshots without locks. Snapshot swaps and delta emission SHALL be atomic with respect to each other.

### Requirement: State resilience
Deserialization of untrusted or corrupt state blobs SHALL return errors (never panic), verified by a fuzz target; `export-state` / `import-state` SHALL require the master secret.

