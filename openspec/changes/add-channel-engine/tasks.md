# Tasks: add-channel-engine

- [x] Channel record + `default` pseudo-channel inheritance
      (settings.rs `ChanSettings::inherit`); `chanset` parsing with
      wraith validation bounds (full table: ban-type 0-29, caps
      0-100, times ≤525600m, knock/flood-exempt enums, deflags);
      `flood-*` wildcard sets all 12 thresholds; `need-*` dead
      upstream → Ignored. `chanset *` fleet-wide owner-only gating
      and `+private`/groups owner-only checks land with the hub-side
      command surface (add-bot-coordination owns the partyline/DCC
      command routing); the parsing/validation layer is complete
- [x] Full flag set (flags.rs): 24 bits with wraith `def_chanset`
      defaults (+enforcebans +dynamicbans +userbans +cycle
      +userexempts +userinvites), take⇒closed+bitch interlock,
      token parse/render
- [x] Full settings set (settings.rs): chanmode/topic ({}→[] rewrite,
      parsed-not-enforced as upstream)/limit(=raise, 20)/fish-key/
      ban-type 3/caps-limit/color-limit/closed-*/voice-*/deflags
      (revenge=react default)/knock/flood-exempt/flood-lock-time
      120/auto-delay 5/homechan-user/protect-backup 1/flood family
      with wraith N:T defaults (ctcp 5:30, deop 8:10, mpub 20:1,
      mbytes 1000:1, mctcp 7:1, mjoin 6:1; bare number ⇒ 1s window)
- [x] Mode enforcement: deop of `+d` users; randomized bitch sweeps
      (randint(10) method table, botbitch non-bot rule, post-op
      bitch_sweep); ban enforcement kicks (on join and on new +b);
      closed-channel kick/ban response; sticky-mask re-add on
      removal (and `-userbans` removal restoration); protected-mode
      restoration from `chanmode` (+group must stay set, -group
      unset); desync kicks for unopped-member mode sources
      (+nodesynch suppresses; server sources exempt); +take sweep
      (shuffled MODES-batched mass-deop, bots spared); deop-of-bot
      revenge (regain + policy kick/deop/ignore per `revenge`);
      kickflood punishment + auto-rejoin on own kick. **Remaining**:
      key fights and topic/key/limit restore with live mode
      inventory (367/328/331/332 numeric feeds — driver follow-up)
- [x] Mask management (masks.rs): global + per-channel
      ban/exempt/invite with `%XdXhXm` expiry (per-unit caps),
      sticky `*reason` prefix, reasons ≤307, creators, 60s sweep,
      exempt retention while matching, ban-type shaping (bantype.rs
      0-29 incl. digit masking `?`/`*`, IPv4 class-C, IPv6 tail);
      activation display
- [x] Flood system (flood.rs + engine): per-user (pub/notice/ctcp/
      bytes/join/nick) + mass (mpub/mbytes/mctcp/mjoin → +im lockdown
      for flood-lock-time), caps/color offense detection; exemptions
      in wraith order (bots, +x, flood-exempt op/voice levels);
      punishment paths (kick / +floodban quickban per ban-type /
      voice+moderate devoice+EVOICE). **Deferred**: private-to-bot
      floods with auto-ignore (needs the ignore surface — wired with
      add-bot-coordination), flood-kick/flood-deop reactive kicks and
      massdeop deflag application (state machine present, event
      sources land with KICK/MODE numeric feeds)
- [x] Caps/color offense detection with punishment (engine tests)
- [x] Auto-limiter with hysteresis (limit.rs): odd raise rounds up,
      band = raise>>2 around the set limit, split retention, no
      lowering path (upstream parity), zero raise disables
- [x] Voice policy: +voice blanket on join (excludes +q), EVOICE
      punishment state (devoice + skip until re-earned),
      voice-moderate devoice path; voicebitch/voice-non-ident gates
      land with role wiring (add-bot-coordination)
- [x] Netsplit: split detection (exact 2-fragment dot heuristic),
      wait-split 1000s retention + sweep purge, lonely-channel
      cycling when members−split == 1; op coordination preference
      deferred to add-bot-coordination (needs the botnet view)
- [x] KNOCK (710) policy (op/voice/user/none tiers invite eligible
      knockers); INVITE acceptance with a flood guard (≤3 per 10s,
      known channels only). homechan + homechan-user + bewm flow —
      deferred to add-bot-coordination (partyline/user surfaces)
- [x] Closed-channel full policy (closed-invite/private variant
      enforcement); +take sweep
      (closed_response now asserts the wraith enforce_closed variants:
      +i under closed-invite (default 1), +p under closed-private;
      the massop half of the take sequence runs in the sweep while a
      channel is held closed — MODE +o for fleet bots present without
      op, batched 3/line — joining the existing shuffled massdeop
      take_sweep. Tests: closed_variants_assert_invite_and_private,
      take_massops_fleet_while_closed)
- [x] RBL lookup on join (reverse-IP walk, timed bans); DNS
      resolution with the join host
      (engine emits Action::Rbl for unknown users from plain-IP hosts
      when the channel sets rbl=1 (zones via rbl-zones, default
      dnsbl.dronebl.org; ban minutes via rbl-bantime, default 60);
      known users are exempt; the leaf driver runs the reverse-IP
      walk off the hot path (spawn_blocking) and applies MODE +b +
      KICK + a timed -b. Test: rbl_emitted_for_unknown_ip_joinners_only.
      Scope note: cloaked/vhost names are skipped — the WHOX-IP
      shortcut lands when the runtime tracks WHOX IPs on members)
- [x] Fleet ops: +chan/-chan propagation, slowjoin/slowpart,
      cycle/down coordination
      (+chan/-chan: the replica drives the engine — join_missing
      emits channels present in state but not joined, part_orphaned
      parts channels whose policy vanished (hub deltas carry both);
      slowjoin: one join per 10s tick with a 25% deferral chance
      (≥10s spacing, ±25% jitter); rc `cycle [chan]` and `down`
      coordinate PART+JOIN / fleet-down per bot through the scheduler
      pacer. Test: slowjoin_and_slowpart_track_the_replica)
- [x] Regression tests per punishment path + hostile fixtures
      (tests/engine.rs: bitch method table, +d deop, enforcebans
      join/new-ban, flood kick/quickban/devoice, exemptions, caps,
      mass-join lockdown, netsplit shapes/retention/purge/lonely
      cycle, hostile MODE/JOIN/message volleys). **Live-verified**:
      leaf joined replica channels after sync, hostile join from a
      banned host produced a real penalty-paced
      `KICK #lockdown stormer :banned` on the wire

254 tests workspace-wide, clippy clean. Engine wired into
`run_leaf_bot` (Event::Line → engine → scheduler sends; joins on
registration after the replica fills).
