# Tasks: add-reliability-rules

- [ ] Workspace-level clippy lints as errors: panic, unwrap_used, expect_used, todo, unimplemented, unreachable, indexing_slicing, arithmetic_side_effects (tests exempt via cfg_attr; allow requires inline justification)
- [ ] Per-crate thiserror error enums; no Box<dyn Error> at module boundaries
- [ ] Edge-validation audit: IRC lines, tandem lines, HTTP requests, config, state blobs rejected early with context
- [ ] Supervision: bounded-backoff task restarts; restart-storm detection (N within M) triggering controlled global degrade (keep IRC links, stop acting on stale state, alarm) — never exit
- [ ] Graceful shutdown: SIGTERM → hub writes state, listeners close, logs flush, exit 0; leaves do not part channels across restarts
- [ ] Timers recompute next fire from `now` (no catch-up bursts after clock jumps/suspend)
- [ ] Bounded queues everywhere; documented drop/coalesce policy per producer (mode queue > chat queue)
- [ ] Fuzz targets in CI: tandem codec, IRC line parser, mask matcher, JSON config loader, state deserializer
- [ ] CI gate: clippy + fmt + test + fuzz smoke on every PR; deny warnings
- [ ] Chaos test: kill -9 a leaf mid-sync; verify hub and siblings unaffected and leaf converges on restart
