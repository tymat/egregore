# reliability Specification

## ADDED Requirements

### Requirement: No-panic enforcement
Production code SHALL contain no `panic!`, `unwrap`, `expect`, `todo!`, `unimplemented!`, or `unreachable!`, and no unchecked slicing or unbounded arithmetic on untrusted data. CI SHALL deny the corresponding clippy lints as errors across all crates; any `#[allow]` SHALL carry an inline justification comment.

#### Scenario: CI rejects unwrap
- **WHEN** a PR introduces `unwrap()` in production code
- **THEN** CI fails with the clippy unwrap_used error

### Requirement: Edge validation
All untrusted input (IRC lines, tandem frames, HTTP requests, config files, state blobs) SHALL be parsed by total functions that reject early with logged context; malformed input affects only that item.

### Requirement: Supervision and degradation
Every task SHALL run under supervision with bounded exponential backoff restarts. Restart storms (N restarts within M) SHALL trigger a controlled global degrade - keep IRC connections, suspend actions based on possibly-stale state, raise alarms - and SHALL never exit the process.

#### Scenario: storm degrade
- **WHEN** a subsystem task restarts beyond the storm threshold
- **THEN** the bot enters degraded mode, logs an ERROR with span trace, and keeps IRC connectivity

### Requirement: Graceful shutdown
On SIGTERM the hub SHALL persist state, close listeners, and flush logs before exiting 0. Leaves SHALL exit without parting channels (silent rejoin parity across restarts).

### Requirement: Catch-up-free timers
Repeating timers SHALL recompute their next fire time from the current clock; clock jumps or process suspension SHALL NOT produce burst catch-up execution.

### Requirement: Bounded backpressure
Inter-task queues SHALL be bounded with per-producer drop/coalesce policies (action traffic prioritized over chat); saturation SHALL be surfaced as a metric, never an unbounded growth of memory.

### Requirement: Fuzz coverage
The tandem codec, IRC line parser, mask matcher, JSON config loader, and state deserializer SHALL have cargo-fuzz targets run in CI; any panic discovered is a release-blocking defect.

