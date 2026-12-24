# Tasks: add-observability

- [ ] tracing setup: structured spans per subsystem/link/channel; human console + JSON file/journal formats; RUST_LOG-style targets
- [ ] Console-flag parity: one-letter classes (m p j k c o b r x e g u s d w v t h) mapped to per-user console subscriptions and file targets
- [ ] Duplicate suppression ("last message repeated N times")
- [ ] Leaf→hub log forwarding via tandem `lo`; hub timestamps normalized via `ts`
- [ ] Traffic accounting per class (irc/botnet/console/transfer) × direction, today + lifetime, 03:00 rollover, formatted display
- [ ] Metrics endpoint (flag-gated, TLS listener): link states, queue depths, flood counters, role assignments, op-cookie failures, task restarts
- [ ] Debug surfaces (web + API): timer inventory, connection table, DNS resolver state/cache with flush, fake-message counters
- [ ] Secret redaction filters; test that passwords/keys/hostmask-derived secrets never appear in output
- [ ] Non-blocking logging (bounded channels with drop-oldest policy + alarm on saturation)
