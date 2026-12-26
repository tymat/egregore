# Proposal: add-observability

## Why

Operators need wraith's operational introspection - logging discipline, traffic accounting, debug surfaces - delivered as modern structured telemetry (docs/FEATURES.md section 14; ARCHITECTURE section 12).

## What Changes

- Capability `observability` is ADDED: tracing-based logging with console-flag parity, duplicate suppression, leaf->hub log forwarding, traffic accounting, metrics endpoint, debug surfaces, secret redaction.

Parity impact (FEATURES.md): section 14 - log classes, dup suppression, traffic counters (today/total, 03:00 rollover), `.timers`/`.dccstat`/ `.dns`-equivalent surfaces are parity; delivery modernized (tracing, Prometheus).

Security impact: no secret ever reaches a log line - redaction filters over password-adjacent and key material fields.

Reliability impact: logging is non-blocking (bounded channels); log-path failures alarm without stopping the bot.

Depends on: add-web-gui, add-tandem-protocol (`lo`).

## Impact

- Specs: `observability/spec.md` (ADDED)
- Code: all crates (tracing instrumentation), `crates/egregore-web` (metrics/debug routes)

