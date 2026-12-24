# Tasks: add-fleet-updates

- [x] Artifact format: `egregore-<target>-<version>` + detached Ed25519 signature file (crates/egregore-updates::artifact — ArtifactId parse, ReleaseKey/ReleaseSigner ed25519-dalek, verify_artifact_files gate; tampered/missing-sidecar/malformed-hex tests)
- [ ] Hub upload (web UI / REST / artifact dir) with immediate signature verification; reject unsigned or mismatched artifacts
- [ ] Deploy orchestration: offer to leaves over `egregore-update@egregore` respecting `update-hub` bot flag and buildts comparison; forced re-offer per bot
- [x] Leaf verification primitive: same detached signature against a pinned release key (ReleaseKey::from_hex) — reject on any mismatch; the runtime leaf wiring (config field + pre-install call) lands with the deploy orchestration below
- [x] Atomic self-replace: write temp → fsync → 0755 → rename over own executable + directory fsync (crates/egregore-updates::install), re_exec via unix exec; failure at any step restores the previous binary and clears the temp (tested); leaves re-derive state from hub on reconnect (existing sync machinery)
- [x] Rollback primitive: previous binary retained per node (`<exe>.old`), rollback() restores it and clears retention (tested, incl. double-rollback); the `egregore rollback` subcommand and hub-side revert land with the deploy orchestration below
- [ ] Version matrix in web UI (bot × version × buildts)
- [ ] Failure semantics: any step failing leaves the running version in place; transfers abort cleanly without dropping the SSH session
- [x] Tests: tampered artifact rejected (byte-flip + wrong key + malformed hex + missing sidecar), interrupted install (blocked temp path → previous binary restored), rollback path. Remaining with the orchestration: mid-stream transfer abort over the SSH subsystem

**Deferred with owner (next session)**: hub upload surface (web/REST + artifact dir with the verify gate), deploy orchestration over `egregore-update@egregore` (update-hub bot flag, buildts comparison, forced re-offer), leaf-side config field for the pinned release key + the verify→install→re-exec pipeline in the leaf runtime, `egregore rollback` subcommand, hub revert, web version matrix (bot × version × buildts — the netview already carries version strings from the tandem handshake).
