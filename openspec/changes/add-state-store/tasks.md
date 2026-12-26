# Tasks: add-state-store

- [x] State document types: users, channels, masks (ban/exempt/invite/ignore), settings, notes, groups, audit log (serde; schema version field)
- [x] AES-256-GCM encryption at rest; data key via HKDF-SHA256 from configured master secret; authenticated header carrying schema version
- [x] Atomic persistence: write temp file, fsync, rename; retain `~` previous generation; daily timestamped backup rotation; midnight backup timer
- [x] Corrupt/unopenable state file: fall back to `~` backup with ERROR alarm, never exit (integration test: truncate state file mid-write simulation)
- [x] Single-writer state actor; reads via arc-swap published immutable snapshots; every mutation emits (a) new snapshot and (b) share delta
- [x] Full sync on link over `egregore-sync@egregore`: serialize, stream, `s !` end marker on tandem channel; leaf validates schema version, atomically swaps in-memory state, reports readiness - completion is a two-signal handshake (in-stream sentinel + `s !`; the sync channel and tandem channel have no cross-channel ordering)
- [x] Delta share engine: wraith sub-command set (`n k a +h -h h c +cr -cr chchinfo +m -m +mc -mc ms +i -i cset`) emitted per mutation
- [x] Per-leaf replay journal: deltas queued while a leaf is mid-resync flushed after its `s rd` readiness report; journal entries expire after 300s
- [x] Delegated mutations only: per-bot botset values, bot OS info, laston flowing hub-ward - leaves cannot mutate other shared state (hub engine refuses cross-handle `s a`/`s c` with a SECURITY log)
- [x] `egregore export-state` / `import-state` gated on master secret (env reference or hidden tty prompt; wrong secret refuses)
- [x] Migration hook: schema version check on load; hub-side migration before sync (v1 baseline; future versions checked, newer-than-build rejected)
- [x] Fuzz target: state deserializer over arbitrary bytes (must Err, never panic) - `fuzz/state_deserialize.rs`, plus deterministic 10k-input stress tests in crypto/persist on stable
- [x] Test: two leaves linked simultaneously, one mid-resync, both converge to identical state (`tests/replication.rs`)

