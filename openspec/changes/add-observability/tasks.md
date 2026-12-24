# Tasks: add-observability

- [x] tracing setup: structured spans per subsystem/link/channel; human console + JSON file/journal formats; RUST_LOG-style targets
  (egregore-observability logger.rs: TelemetryLayer for tracing_subscriber
  with `class`/`message` fields; human console ring + JSONL at
  state_dir/egregore.log.jsonl; EGREGORE_LOG letters as the target
  selector. Unit-tested: format, env parse, layer dispatch.)
- [x] Console-flag parity: one-letter classes (m p j k c o b r x e g u s d w v t h) mapped to per-user console subscriptions and file targets
  (classes.rs: 18 Class variants + ClassSet bitmask (wraith table is 18
  letters); POST /api/v1/profile/console-flags stores per-user letters;
  console_session filters tagged "c|text" deliveries per subscription;
  every JSONL line carries the class letter as the file-target field.
  Tested: ClassSet round-trips, default_view, rbac matrix rows.)
- [x] Duplicate suppression ("last message repeated N times")
  (logger.rs DupSuppressor: 30s window, flushes the repeat count.
  Unit-tested.)
- [x] Leaf→hub log forwarding via tandem `lo`; hub timestamps normalized via `ts`
  (lo.rs percent-encoded payloads; leaf forwards every event + a 60s
  metric snapshot over `lo`; hub 60s timesync beacon `ts <unix>`;
  leaf applies clock_offset/normalize to forwarded stamps. Unit-tested
  incl. malformed-shape None paths.)
- [x] Traffic accounting per class (irc/botnet/console/transfer) × direction, today + lifetime, 03:00 rollover, formatted display
  (traffic.rs TrafficAccountant, tested rollover/format. Wired: botnet
  tx at SshLinkWriter + rx per inbound frame in the hub forwarder;
  console rx (web input) + tx (WebSocket deliveries); transfer rx
  (artifact upload) + tx (deploy offers); irc rx/tx leaf-side via the
  IRC client byte_hook, forwarded as leaf_traffic_bytes{scope} via lo
  and merged into GET /api/v1/debug/traffic.)
- [x] Metrics endpoint (flag-gated, TLS listener): link states, queue depths, flood counters, role assignments, op-cookie failures, task restarts
  (/metrics: metrics_enabled=true serves basic series + the full
  registry (Prometheus text); otherwise admin-gated basic series.
  link_state{bot,state}, queue_depth{queue=links|engine|deltas|deploy},
  leaf_flood_punishments_total (lo), egregore_user_flags (roles),
  op_cookie_failures_total, task_restarts_total, plus rtt_ms,
  tandem_dropped_total, imposter_blocked_total, fake_messages_total,
  deploys_total, leaf_* gauges.)
- [x] Debug surfaces (web + API): timer inventory, connection table, DNS resolver state/cache with flush, fake-message counters
  (GET /api/v1/debug/{timers,connections,dns,dns/flush,traffic};
  connections carries per-nick fake_messages + total (every spoofed
  frame counts, hub-side cumulative map); dns exposes cache rows +
  lookup/hit stats; timers snapshot; traffic adds leaf_plane IRC rows.
  rbac matrix covers the gates.)
- [x] Secret redaction filters; test that passwords/keys/hostmask-derived secrets never appear in output
  (redact.rs: field-name markers, key=value/key: value pairs, eg.
  tokens, PEM blocks; applied on log ingestion paths; unit tests feed
  secret-adjacent events.)
- [x] Non-blocking logging (bounded channels with drop-oldest policy + alarm on saturation)
  (logger.rs: 4096-entry ring, drop-oldest + saturated latch + alarm
  event, dedicated writer thread; producers never block. Unit-tested.)
