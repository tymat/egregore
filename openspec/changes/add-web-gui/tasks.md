# Tasks: add-web-gui

- [x] TLS listener: rustls, TLS 1.3 preferred (1.2 allowed for
      compat), `web_tls` cert (fullchain) + key; self-signed fallback
      generated on first start with dashboard banner; mtime-watch hot
      reload (60s stat cycle, failed reloads keep the old cert —
      live-verified with a renewed serial and a garbage-cert failure)
- [x] Security headers: CSP, HSTS, X-Frame-Options deny, nosniff,
      no-referrer (middleware on every response; no plaintext listener)
- [x] RBAC middleware mapping flag letters to routes/pages;
      private-channel isolation (`private` setting); higher-level
      invisibility (`can_view_record`/`can_view_channel` filters);
      uniform 403 refusals, all audited (rbac.rs matrix test)
- [x] Delegated channel administration: within channels they op only —
      view users, add scoped accounts (e-mail + one-time password shown
      once, or grant existing accounts), grant channel flags ≤ own
      (voice is op-grantable by design), no global flags, no
      cross-channel reach, no self-escalation, no password resets of
      existing accounts (takeover guard)
- [x] Self-service profile: password change (current-password check),
      nick register/unregister (cross-account uniqueness), hostmask
      add/remove with sanity rules (nick!user@host or bare CIDR,
      HOSTMASK_CAP 20), full audit
- [x] Admin pages: askama dashboard (users/channels/bots/audit tables,
      self-signed banner, flag-gated sections) + REST for every
      mutation: channels CRUD (+chan semantics, settings editor with
      numeric validation), users CRUD (flags editor with implication
      checks in the store), bots view, settings surface, audit viewer
- [x] WebSocket console: channel-0 welcome, session-cookie auth,
      cross-client relay (live-verified; needs
      `serve_connection_with_upgrades`). Partyline parity beyond
      channel 0 — per-user console flag masks, numbered/`*` channels,
      away/idle, motd, note delivery, tandem relay — lands with
      `add-bot-coordination`, which owns the console-frame producers
- [x] REST /api/v1 mirroring every mutation; fleet command targeting
      (exact, `*`, `?`, `%group`) with dangerous-command blocklist
      (8 entries, first-word match, `confirm_dangerous` opt-in)
- [x] Enrollment wizard: keypair generation, config emission with the
      hub hostkey pinned and inline privkey, authorized_keys append,
      bot user-record creation — live-verified end-to-end (emitted
      config linked, tandem handshake, full state sync)
- [x] Metrics endpoint (a/n/m gated): link states, bots/users/channels
      counts, audit entries (Prometheus text); deeper counters (queue
      depths, flood, restarts, op-cookie failures) land with
      `add-observability`, which owns the counter plumbing
- [x] Botnet views: /api/v1/bots joins the live netview (linked,
      version, RTT from tandem events); lag/version matrix on the
      dashboard; traffic display lands with `add-observability`
- [x] Tests: RBAC matrix (routes × persona classes in tests/rbac.rs),
      delegation boundary cases (ceiling, non-op channel, global
      escalation, takeover guard, private-channel isolation), wizard
      end-to-end (config parses via core LeafConfig, authorized_keys
      and bot-record side effects, OTP login); 150 tests workspace-wide
