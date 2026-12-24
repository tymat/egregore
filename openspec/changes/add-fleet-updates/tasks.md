# Tasks: add-fleet-updates

- [ ] Artifact format: `egregore-<target>-<version>` + detached Ed25519 signature file
- [ ] Hub upload (web UI / REST / artifact dir) with immediate signature verification; reject unsigned or mismatched artifacts
- [ ] Deploy orchestration: offer to leaves over `egregore-update@egregore` respecting `update-hub` bot flag and buildts comparison; forced re-offer per bot
- [ ] Leaf verification: same detached signature against pinned release key from config; reject on any mismatch with loud log
- [ ] Atomic self-replace: write temp, fsync, rename over own executable, re-exec; leaves re-derive state from hub on reconnect
- [ ] Rollback: previous binary retained per node; `egregore rollback` and hub-side revert command
- [ ] Version matrix in web UI (bot × version × buildts)
- [ ] Failure semantics: any step failing leaves the running version in place; transfers abort cleanly without dropping the SSH session
- [ ] Tests: tampered artifact rejected on hub and leaf; interrupted transfer mid-stream; rollback path
