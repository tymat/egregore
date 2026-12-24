# Tasks: add-irc-client

- [x] Connection: pool rotation with shuffle-on-load (pool.rs),
      `server-cycle-wait` backoff (default 30s, full-cycle gating),
      jump support — `Command::Jump` on the driver; the web/IRC
      `.jump` route-in rides the `rc` fleet frame whose leaf-side
      executor lands with `add-bot-coordination`; TLS per entry
      (`ircs://`), IPv6 literals end-to-end
- [x] Line parser: RFC1459 + casemapping switch (rfc1459 vs ascii vs
      strict-rfc1459 from 005); 512-byte caps both directions;
      fuzz target `fuzz_targets/irc_parse_line.rs` + 20k random-line
      stress test
- [x] `004`/`005` negotiation: MODES, NICKLEN, MONITOR, NETWORK,
      PENALTY, WHOX, DEAF, CALLERID, EXCEPTS, INVEX, CPRIVMSG/CNOTICE,
      MAXBANS, MAXLIST, CASEMAPPING, CHANTYPES; per-connection state —
      fresh `ServerFeatures` + `scheduler.reset()` on every rotation
- [x] Output scheduler: five queues (mode/server/help/play/cache —
      cache is a persistence buffer, never dequeued), 200ms tick +
      enqueue-time flush, burst accounting with flood-count decay,
      wraith penalty table (clamped [2,99], MSGRATE credit) +
      reactive KICK/WHOIS penalties, stackable fast-dequeue (max 4
      targets, comma/space per network tables — implemented working,
      fixing wraith's dead NETWORK branch), duplicate suppression
      (per-queue full-line, PLAY exempt), front-insert `_NEXT`
      variants for MODE/SERVER/HELP, maxqmsg overflow drops
- [x] Connect-burst: 18s window at rate 40 on hybrid/ratbox/
      charybdis/ircd-seven (family from the 004 version string;
      hybrid excluded from flood-count accounting), grace-ending
      classification (burst_ok/burst_mode_ok) with demotion to HELP
- [x] Nick management: primary + jupenick, BX-style rotation
      (append altchars, rotate last char, random fallback,
      NICKLEN-aware), 433/432/437 with jupe-state tracking,
      ISON (10s poll) / MONITOR (730/731) regain with the 2s
      debounce, `Command::Release` on the driver — the botnet `rn`
      frame wiring lands with `add-bot-coordination`
- [x] Health: 15s connect timeout (conn.rs), 30s PING cadence with
      timestamp payloads, stoned detection (500s pong deadline →
      jump), 30s-to-001 registration budget, 451/465/ERROR rotation,
      lag tracking fed back into the scheduler (lag > 5 doubles the
      post-send shift), kline/ERROR fatal paths
- [x] WHOX member enumeration on join and on demand (`Command::Who`),
      wraith field set `%c%h%n%u%f%r%d%i` with ratbox-canonical 354
      parsing (numeric IPs, hidden-IP handling), chained WHO with
      one in flight (315 admits the next — wraith's intended chain,
      fixing the inverted upstream condition)
- [x] DEAF `+D` / CALLERID `+g` self-management: 005-triggered MODE
      emission with config toggles, 10s conflict-resolution loop in
      the driver — the need-chatter inputs (floodbot flag, auth
      channel activity) and 718 ACCEPT policy require user records,
      landing with `add-channel-engine`/`add-bot-coordination` (the
      driver surfaces 718 as an event for them)
- [x] Untrusted-input posture: length-capped framing with over-long
      line discard and bounded buffers (reader.rs), total parser
      (never a panic), per-line error isolation; hostile-fixture
      regression tests (poison volley keeps the driver answering)
- [x] Integration tests against a mock ircd (tests/common): burst
      window (30 JOINs drain inside the window), penalty queue
      behavior (PART debt spaces the following JOIN), nick
      collision + MONITOR regain, 005 variations (casemapping
      switch, negotiation reset), WHOX chain, fatal rotation +
      reconnect, poison survival; live-verified: leaf with IRC +
      tandem planes concurrently (registration, negotiated
      features, usermodes `+iws`, MONITOR, PING cadence, hub link +
      full state sync)

Deferred with owners noted: `.jump`/`rn` leaf-side `rc` execution
(add-bot-coordination), away cloaking (add-ctcp-cloaking §6),
need-chatter/718 policy (channel engine + coordination).
