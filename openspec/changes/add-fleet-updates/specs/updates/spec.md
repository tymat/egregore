# updates Specification

## ADDED Requirements

### Requirement: Signed artifacts
Update artifacts SHALL carry detached Ed25519 signatures. Both the hub (on upload) and each leaf (before installing) SHALL verify the signature against the pinned release key; verification failure SHALL abort the update with a loud log entry.

#### Scenario: tampered artifact on leaf
- **WHEN** a leaf receives an artifact whose signature does not verify
- **THEN** the artifact is discarded, the running version is untouched, and the attempt is reported to the hub

### Requirement: Deploy orchestration
A single hub-side deploy SHALL offer updates to eligible leaves over the update SSH subsystem, respecting the `update-hub` bot flag and version (buildts) comparison, with per-bot forced re-offer.

### Requirement: Atomic self-replace
Leaf installation SHALL write a temporary file, fsync, and atomically rename over the running executable before re-exec. A failed or interrupted install SHALL leave the previous binary running.

### Requirement: Rollback
The previous binary SHALL be retained per node; `egregore rollback` and the hub-side revert SHALL restore it.

### Requirement: Fleet visibility
The web UI SHALL show a version matrix (bot x version x build timestamp) exposing partial deployments.

