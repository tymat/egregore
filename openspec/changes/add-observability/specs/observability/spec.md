# observability Specification

## ADDED Requirements

### Requirement: Structured logging with console-flag parity
Logging SHALL use tracing with structured fields, supporting the wraith one-letter console classes (`m p j k c o b r x e g u s d w v t h`) as per-user console subscriptions and as file targets, with duplicate-message suppression and hub-side timestamp normalization via timesync.

### Requirement: Leaf log forwarding
Leaves SHALL forward log events to the hub via tandem `lo` for centralized console delivery and persistence.

### Requirement: Traffic accounting
The system SHALL account bytes per class (irc, botnet, console, transfer) per direction, split today/lifetime, rolling over daily at 03:00, displayed via web/API.

### Requirement: Metrics endpoint
A flag-gated `/metrics` endpoint SHALL expose link states, queue depths, flood counters, role assignments, op-cookie failures, and task restart counts in Prometheus text format.

### Requirement: Debug surfaces
Web/API surfaces SHALL expose the timer inventory, connection table, DNS resolver state with cache flush, and botnet fake-message counters (wraith `.timers`/`.dccstat`/`.dns` parity).

### Requirement: Secret hygiene
No log line, metric, or debug surface SHALL contain passwords, keys, or one-time tokens; redaction filters SHALL be verified by tests feeding secret-adjacent events.

### Requirement: Non-blocking telemetry
Logging SHALL be buffered through bounded channels; saturation SHALL drop-oldest with an alarm rather than block producers.

