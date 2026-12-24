# Tasks: add-reliability-rules

- [x] Workspace-level clippy lints as errors: panic, unwrap_used, expect_used, todo, unimplemented, unreachable, indexing_slicing, arithmetic_side_effects — enforced since the first change via [workspace.lints.clippy] in the root Cargo.toml (tests exempt per-crate via cfg_attr headers); integer_division/string_slice stay warn
- [x] Per-crate thiserror error enums; no Box<dyn Error> at module boundaries
  (audit: all 8 lib crates define thiserror enums — botnet codec/session,
  core error.rs, irc conn/line, ssh authorized_keys/client/hostkey, store
  crypto/persist, web/channels/updates; grep finds zero `Box<dyn Error>`
  in lib crates; it survives only in the CLI composition root (main.rs
  run()/cmd_* entry points) where the chain is printed and the process
  exits — not an inter-crate boundary)
- [x] Edge-validation audit: IRC lines, tandem lines, HTTP requests, config, state blobs rejected early with context
  (IRC: LineReader overlong-line discard + newline-flood guard (tested),
  total parse_line; tandem: total codec parse + origin-first anti-spoof;
  HTTP: axum extractor 4xx paths, saturating b64_decode, 256MiB deploy
  body cap, RBAC matrix over every route; config: from_json_str +
  field-context validate + 0600 mode check (observed live);
  state: serde + migrate schema gate + `~` fallback generation with
  alarms; fuzz targets hammer codec/line/mask/config/state parsers)
- [x] Supervision: bounded-backoff task restarts; restart-storm detection (N within M) triggering controlled global degrade (keep IRC links, stop acting on stale state, alarm) — never exit
  (launcher.rs: per-bot process supervision, exp backoff 1s→60s with
  jitter, HEALTHY_UPTIME reset (tested); leaf transport: FailoverBackoff
  exp+jitter; NEW StormGuard in bot.rs: 5 session restarts within 120s
  trips a degrade latch — sweep actions suspend (stale replica), IRC +
  links stay up, NET ALARM via lo Warn + leaf_degraded gauge, lifted by
  a ≥60s stable session; the process never exits. Unit tests cover
  trip/recover/healthy-spacing)
- [x] Graceful shutdown: SIGTERM → hub writes state, listeners close, logs flush, exit 0; leaves do not part channels across restarts
  (LIVE verified on the rig: SIGTERM hub → "hub `rig-hub` stopping",
  exit code 0, state persisted with `~` rotation; SIGTERM leaf →
  "leaf bot `botA` stopping", exit 0, hub unaffected (API serving,
  sibling linked); leaves emit no QUIT/PART at shutdown — the socket
  drops (silent-rejoin parity), confirmed by grep: no such command is
  ever composed on the shutdown path)
- [x] Timers recompute next fire from `now` (no catch-up bursts after clock jumps/suspend)
  (every tokio::time::interval site now sets
  MissedTickBehavior::Skip: IRC driver tick/ping/regain/conflict
  (pre-existing), leaf 10s engine tick, hub session sweeper, console
  auto-away, timesync beacon, state-actor save debounce + day check)
- [x] Bounded queues everywhere; documented drop/coalesce policy per producer (mode queue > chat queue)
  (inventory: leaf to/from-hub 64, sync 64, update 16; hub links 16,
  ssh events 256, engine 64, deltas 256, deploy 16, tandem core 256,
  per-link outbound 64, console per-client 64 — try_send drop-on-full
  for closed clients; NEW: IRC driver events bounded 4096 —
  backpressure, never drop, saturation counted — and commands bounded
  1024 — drop+count (advisory); outbound flood lives in the scheduler:
  maxqmsg overflow drop + duplicate coalescing with Mode > Server >
  Help > Play > Cache priority (tested); saturation surfaces as
  leaf_irc_event_backpressure_total / leaf_irc_commands_dropped_total
  (lo → /metrics) and queue_depth{links,engine,deltas,deploy})
- [x] Fuzz targets in CI: tandem codec, IRC line parser, mask matcher, JSON config loader, state deserializer
  (7 cargo-fuzz targets: tandem_codec (NEW, render-canonical
  round-trip), irc_parse_line, mask_match, parse_hub, parse_leaf,
  parse_server_entry, state_deserialize; nightly `cargo fuzz build`
  verified locally (exit 0); ci.yml gains a `fuzz` job —
  rust:nightly-bookworm + clang + cargo-fuzz, 10s smoke per target;
  any panic found is release-blocking)
- [x] CI gate (.github/workflows/ci.yml): fmt --check + clippy --all-targets (the workspace config denies the panic family) + cargo test on every push/PR. Fuzz smoke deferred: cargo-fuzz needs nightly + dedicated runners; the deterministic stress suites (codec 50k-line, mask 20k-case, config loader) already run in the normal test job
- [x] Chaos test: kill -9 a leaf mid-sync; verify hub and siblings unaffected and leaf converges on restart
  (LIVE rig: hub + botA + botB, 153-user state; kill -9 botA (exit
  137): hub cleanly detects ("early eof" → botA DOWN), web API keeps
  serving, botB unaffected; botA restart → relinks, full state sync
  (153 users) + readiness marker; API shows both linked)
