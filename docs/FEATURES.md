# Egregore — Feature Set

Version 0.1 (design draft) · 2026-12-23

The complete feature specification for Egregore, derived line-by-line
from the wraith reference source (`artifacts/wraith`) and adjusted for
the modernized architecture ([ARCHITECTURE.md](ARCHITECTURE.md)).

Each feature carries a marker:

- **[parity]** — same behavior as wraith (implementation modernized, user
  semantics unchanged).
- **[modernized]** — same capability, delivered with the new SSH/web/file
  architecture.
- **[new]** — capability wraith did not have.
- **[dropped]** — deliberately not carried over, with reason.

Wraith file/line references (`wraith:src/...`) identify where the
behavior is defined in the reference source.

---

## 1. Summary of What Changes

| Area | Verdict |
|---|---|
| Botnet transport & security | **Modernized** — SSH-2, `authorized_keys`, host-key pinning |
| Management | **Modernized** — TLS web UI + REST + WebSocket console replaces telnet/DCC partyline |
| Configuration | **Modernized** — JSON files (`egregore -c config.json`) replace binary-embedded encrypted config |
| IRC behavior, channel management, floods, roles, cookies, bans | **Parity** |
| Users, flags, hostmasks, notes, groups | **Parity** (password hashing modernized) |
| State replication, fleet updates, traffic stats, logging | **Parity** over new transports |
| Multi-bot-per-binary, localhub, DCC chat for humans, anti-tamper opsec | **Dropped** (multi-bot launching retained via one config + one command; see §15) |

## 2. Botnet, Topology & Linking

- **[parity]** Hub/leaf topology: hubs never connect to IRC; hubs are the
  only bots that store the userfile and channel state on disk
  (`wraith:README.md:18-19`). Leaves are stateless drones holding state
  in memory, received on link.
- **[modernized]** Link establishment: leaf makes an **outbound** SSH
  connection to its configured hub (ordered hub list with exponential
  backoff + jitter). No listening ports on leaves. Wraith's telnet
  listener, ident probing, and reverse/forward DNS confirmation on
  inbound connects are replaced by SSH key authentication.
- **[modernized]** **Bot enrollment via `authorized_keys`**: adding a
  leaf = generate keypair (`egregore enroll`), append the public key to
  the hub's `authorized_keys` with the bot handle as the key comment,
  create the bot's user record. The hub hot-reloads keys on file change
  and on each connection. Replaces wraith's per-bot link passwords and
  `-telnet!ident@host` bot hostmask checks (`wraith:src/dcc.cc:1838`).
- **[parity]** Hub levels: bots carry a hub level (999 = leaf); hubs may
  link to other hubs; links are refused for bots without channel-op bot
  flag (parity with "rejecting link from non-`+o` bot",
  `wraith:src/dcc.cc:229`).
- **[parity]** Duplicate-in-chain protection: a bot already present in
  the net cannot link again (second session displaces the first with a
  logged reason).
- **[parity]** Version handshake on link: build timestamp, commit,
  version, feature-flags number, role — exchanged before state flows
  (`v`, `tb` tandem codes).
- **[parity]** Keepalive: application-level ping/pong with RTT tracking
  per link; dead links pruned with subtree-loss accounting ("N bots, M
  users lost"); traceroute (`t`/`td`) with per-hop timing; timesync
  broadcast by hubs.
- **[parity]** Botnet views: linked bots, unlinked (down) bots, bot tree,
  per-bot version/OS/shell info, lag to directly connected bots,
  `%group` filtered views.
- **[parity]** Bot groups: named groups (default `main`); channels select
  joining groups; fleet commands can target `%group`; group membership
  matrix view (`wraith:src/cmds.cc` `.groups`).
- **[parity]** Pack name: network identity (`packname` in hub config)
  shown in version strings, banners, and net-wide views (wraith
  packname parity).
- **[parity]** Remote unlink/link requests across the net (`l`/`ul`/`r`),
  remote boot of users (`r` with user target).
- **[parity]** Anti-spoofing: routed messages validated against expected
  next hop; fakes dropped, logged, rate-limited
  (`wraith:src/botcmd.cc:54-65`).
- **[dropped]** Wraith's localhub construct (many bots inside one binary
  on a shared shell, unix-socket local linking). **Retained in spirit:**
  one JSON config may declare several bots, and `egregore -c
  config.json` launches and supervises them all — each as its own
  process. The binary-packing and unix-socket linking are gone; the
  one-command, one-config-per-host ergonomics remain (§ARCHITECTURE 7.1,
  15.1).

## 3. Connectivity & Security

- **[modernized]** **SSH-2 botnet transport**: curve25519-sha256 key
  exchange, AES-256-GCM / ChaCha20-Poly1305, Ed25519 identities.
  Replaces wraith's ghost+case3 scheme (AES-256-ECB with per-line LCG
  key rotation and static compile-time salts, `wraith:src/enclink.cc`).
- **[modernized]** Host-key pinning on leaves (`known_hosts`
  semantics): unknown or changed hub host key = refused connection +
  loud log. No trust-on-first-use.
- **[modernized]** One SSH session, three multiplexed channels (control,
  state sync, updates) — one firewall port for everything. Parity with
  wraith's "no extra ports needed for userfile sharing" now extended to
  binary updates (wraith needed DCC for those).
- **[parity]** Hardened by construction: no password auth on the SSH
  listener, no pty/X11/agent/port forwarding; leaves open **zero**
  listening ports (wraith's `protect_telnet`, closed-by-default DCC
  chat, and one-minute ephemeral chat ports all become unnecessary).
- **[parity]** **Op cookies** (IRC-side, kept): hijack-proof bot-to-bot
  ops. `MODE #chan +o<nick>... -b <cookie>` with HMAC-SHA256 over
  timestamp + randomness + per-bot monotonic counter, per-opped-nick
  hash characters, 3900s slack, replay counters cleared on link.
  Bad cookies kick probabilistically, deprivilege the offender via
  deflag events, and raise hijack alarms (`wraith:src/mod/irc.mod/irc.cc:437-638`).
- **[parity]** Telnet/management flood protections reinterpreted for the
  web plane: connection rate limiting, per-IP and per-account (e-mail)
  login
  throttling, lockout with audit (parity with wraith's 10-connect/5s →
  60-min ignore, `wraith:src/dcc.cc:82`).
- **[parity]** Root refusal: the bot refuses to run as root; config and
  state files must be `0600` (`wraith:src/main.cc:769`).
- **[modernized]** **State encryption at rest**: AES-256-GCM userfile on
  the hub (replaces AES-256-ECB `EncryptedStream`).
- **[dropped]** Host watchdog monitors (wraith's ptrace detection,
  promiscuous-interface check, shell-login check, pid-clone check with
  `ignore/warn/reject/die/suicide` policies) are not carried over. They
  defended the shared-shell threat model — hostile local users on a
  multi-user box. Egregore targets dedicated VM/container deployment
  where host isolation is the platform's responsibility, and a
  compromised host defeats these detectors anyway.

## 4. Web Management Plane

The complete management surface, secured by TLS 1.3:

- **[new]** **TLS certificate management**: web-plane certificate from
  hub config (`web_tls`: fullchain `.crt` + key paths —
  Let's Encrypt/certbot layout directly supported; key `0600`
  enforced; hot-reload on renewal, no restart). Without `web_tls`, a
  self-signed certificate is auto-generated on first start and flagged
  in the UI until replaced (§ARCHITECTURE 8.4, 15.2).

- **[modernized]** Everything the partyline did, in a browser:
  dashboards (net status, channel status, link health), user
  administration, channel administration, bot administration, fleet
  operations, log streaming, chat console.
- **[modernized]** **Authentication — e-mail/password, nickname
  agnostic**: every account (user, operator, master admin) logs in with
  a unique, case-normalized e-mail address and an Argon2id password
  (replacing salted-SHA1). The account — not the nickname — is the
  identity: registered nicks and hostmasks are attributes of the
  account (§10.4), so changing nicks never orphans flags, notes, or
  history. Server-side sessions with idle/absolute expiry and re-auth
  for sensitive operations. Password-based by design; no second factor
  in the core (future-work item).
- **[new]** **Bootstrap master admin**: the hub config defines the
  master admin (`admin_email` + `master_password`, plaintext allowed
  only in a `0600` config, or `master_password_hash` via `egregore
  hash-password`); that account exists as a permanent, undeletable
  owner (`+an`) before any state does.
- **[new]** **Enrollment wizard / client config generator**: generates
  leaf keypairs and complete leaf config JSONs with the hub's host
  key, host, and port pre-populated — the operator never hand-copies
  host-key fingerprints. Web wizard additionally appends the public
  key to `authorized_keys` and creates the bot user record; CLI
  equivalent: `egregore gen-leaf-config --nick a --nick b ...
  [--authorize]` (§ARCHITECTURE 8.1).
- **[parity]** **Authorization = the flag system**: global flags
  `a n m o i j p` and per-channel flags gate every page, form, and API
  route exactly as they gated DCC commands (§10). Users cannot see or
  act on users of higher level; private channels are hidden from
  non-channel ops (parity with wraith whois restrictions).
- **[new]** **Delegated channel administration**: channels support any
  number of operators (per-channel `+o`), all of whom can log in.
  Within a channel they hold `+o` on — and only there — an operator
  can: view the channel and its user list; add users (create a scoped
  account with e-mail + generated one-time password, or grant an
  existing account channel access); grant per-channel flags up to but
  not exceeding their own; manage voice assignments (`+v`, honored
  under `+m` moderation and `voicebitch`). Channel operators cannot
  grant global flags, touch channels they don't op, or escalate
  themselves. No open self-registration — accounts exist only via the
  master admin, owners/masters, or channel operators (scoped).
- **[new]** **Self-service profile**: any logged-in user manages their
  own password (policy checks, generated-password option), registers
  and unregisters nicknames, and adds/removes their own hostmasks
  (CIDR allowed, wraith self-add sanity rules, per-account mask cap,
  fully audited).
- **[new]** **Admin/owner capabilities**: create channels, add operators
  (global or per-channel), create users, assign global flags, and
  initiate password resets (one-time temp password shown once — no
  SMTP dependency). The `+chan`/`+user`/`chattr`/`chpass` command
  semantics delivered as audited web forms.
- **[parity]** **Live console** (WebSocket): the partyline replacement —
  console channels (0 = main, numbered shared channels, `*`-local),
  per-user console flag masks (`m p j k c o b r x e g u s d w v t h`
  letters retained), color/strip preferences, paging, away status,
  motd. Chat relayed across the net through the tandem channel
  (`c`/`a`/`j`/`pt`/`nc`/`aw`/`i` codes).
- **[parity]** Console relay: switch your console session to another
  bot, riding the existing SSH session (replaces `.relay` and its
  relay_port).
- **[modernized]** **REST API** (`/api/v1`): every mutating operation
  scriptable, token-authenticated — the fleet-command surface
  (`.botcmd`-style targeting: exact bot, `*` all, `?` random leaf,
  `%group`, with the same dangerous-command blocklist).
- **[parity]** Audit trail: every management action logged with actor,
  target, timestamp, source (extends wraith's `putlog(LOG_CMDS)`
  discipline).
- **[new]** Prometheus `/metrics` endpoint (flag-gated): link states,
  queue depths, flood counters, restart counts, op-cookie failures.
- **[parity]** Motd management, help system (per-flag-gated command
  reference rendered from the same registry).

## 5. IRC Connectivity (leaves)

- **[parity]** Server pools: rotation with round-robin and shuffle-on-
  load, IPv6 (`[...]` literals), TLS-preferred entries (6697 default)
  alongside plain (6667); `server-cycle-wait` between attempts; jump to
  specific server on demand (`.jump` semantics via web/API/IRC).
  **[modernized]** Pools are declared in the leaf JSON config —
  top-level `servers` shared by all bots in the file, per-bot override
  — with a single entry syntax `[ircs://]host[:port[:password]]`
  (`ircs://` = TLS), collapsing wraith's four-list split
  (`servers`/`servers-ssl`/`servers6`/`servers6-ssl` + `server-use-ssl`
  toggle). Wraith compiled its EFnet defaults into the binary at build
  time (`doc/settings.txt` → `set_default.h`,
  `wraith:src/set.cc:135-138`); Egregore's defaults live in the config.
  Runtime `set`/`botset servers` changes persist in state and take
  precedence (§ARCHITECTURE 15.3).
- **[parity]** Connection robustness: 15s connect timeout, stoned-server
  detection (500s pong deadline) with jump, 451/465/ERROR handling,
  k-line disconnect, reconnect with backoff.
- **[parity]** **`005` negotiation**: MODES, NICKLEN, MONITOR, NETWORK,
  PENALTY, WHOX, DEAF (`+D` self-management with 10s conflict
  resolution), CALLERID (`+g` self-management, auto-ACCEPT of known
  users, 718 handling), EXCEPTS, INVEX, CPRIVMSG/CNOTICE, MAXBANS and
  per-list MAXLIST caps, CASEMAPPING switch (rfc1459 vs ascii) —
  features reset on disconnect, re-negotiated on connect
  (`wraith:src/mod/server.mod/servmsg.cc:355-464`).
- **[parity]** **Connect burst discipline**: 18s burst window with
  elevated rate on burst-aware ircds (hybrid/ratbox/charybdis/ircd-seven),
  grace-ending command classification, queue demotion instead of
  violation (`wraith:src/mod/server.mod/server.cc:133, 211-231`).
- **[parity]** **Output scheduler**: five priority queues (mode / server
  / help / play / cache), 200ms dequeue tick, burst counting with decay,
  IRCnet-style penalty calculation per command type, stackable-command
  fast-dequeue (`MODES`-aware combining), duplicate suppression,
  front-insert `_NEXT` variants (`wraith:src/mod/server.mod/server.cc:144-742`).
- **[parity]** **Nick management**: primary nick + `jupenick` (a nick to
  hold), BX-style nick rotation on collision (append from `altchars`,
  then rotate, then random char, honoring NICKLEN), 432/433/437 handling
  with jupe-state tracking, automatic regain via ISON or MONITOR with
  2s debounce, nick release commands for humans, botnet `rn` release.
- **[parity]** Away cloaking: random-interval AWAY set/clear with
  script-consistent messages (drone realism; part of CTCP cloaking §6).
- **[parity]** Usermode defaults (`+iws` configurable), ident/username
  control (`ident-botnick`), realname control — with a **new per-bot
  `ircname`** config field (wraith forced its default BitchX realname
  on every bot; per-bot realnames now come from the leaf config and
  fall back to the `realname` setting).
- **[parity]** IPv6 end-to-end: v6 server lists, v6 botnet links, v6
  CIDR matching, dual A/AAAA async DNS.
- **[parity]** WHO/WHOX member enumeration on join and on demand,
  capturing user@host and numeric IPs (avoiding DNS where possible);
  chained WHO to avoid SendQ overflow; protection against MAX SendQ
  from WHO replies.
- **[parity]** IRC-server TLS (rustls) with per-server toggle.
- **[optional parity]** FiSH: DH1080 key exchange, per-nick and
  per-channel blowfish keys, `+OK ` message decryption into binds,
  auto-keyx, paranoid mode, key management commands.

## 6. CTCP & Client Cloaking

- **[parity]** **Version cloaking**: selectable fake client personas
  (wraith ships 11 script families — BitchX variants, mIRC, NoNameScript,
  ircN, irssi, XChat, ZNC fakes...); random theme selection per start,
  rotating fake OS/uname data, per-persona kick/ban reason prefixes and
  userinfo strings (`wraith:src/mod/ctcp.mod/ctcp.cc:126-356`).
- **[parity]** CTCP handling true to the persona: CLIENTINFO capability
  listing, FINGER with cloak-aware idle, USERINFO, VERSION, PING (≤80
  chars), TIME, ECHO/ERRMSG; denial-consistent answers for OP/OPS/
  INVITE/UNBAN/WHOAMI ("BitchX: Access Denied"); first-two-replies
  fast-queued (anti-dronemon).
- **[parity]** Auto-away at random intervals with persona-consistent
  messages; `dcc-autoaway` idle away on the console.
- **[modernized]** CTCP CHAT (opening a DCC chat listener for humans) is
  **dropped** — the web console replaces it; no listening port ever
  opens on a leaf.

## 7. Channel Management

### 7.1 Channel flags — full set, wraith semantics

| Flag | Meaning | Marker |
|---|---|---|
| `enforcebans` | kick members matching newly-set bans | parity |
| `dynamicbans` | activate bans only when needed | parity |
| `userbans` / `-userbans` | allow/disallow user-placed bans | parity |
| `closed` | only channel-op-access users may join; enforced with bans/`+i`/`+p` per `closed-*` settings | parity |
| `bitch` | only `+o` users may hold ops (multi-method enforcement) | parity |
| `botbitch` | only bots with `+o` may be opped | parity |
| `take` | on a bot getting opped: mass-op the botnet, mass-deop the channel, then enforce closed+bitch | parity |
| `protect` | takeover response: set botbitch+bitch (+backup per setting), mass-deop the offender | parity |
| `backup` | only backup (`+B`) bots (or matching group) join | parity |
| `secret` | don't advertise the channel on the botnet | parity |
| `rbl` | DNSBL-lookup joiners (per `rbl-servers`) | parity |
| `cycle` | cycle when opless / during split recovery; lonely-channel cycling | parity |
| `inactive` | don't join / part | parity |
| `voice` | voice-role bots voice everyone except `+q` | parity |
| `voicebitch` | only `+v` users may be voiced | parity |
| `nodesynch` | don't fight non-op mode changes (services desync avoidance) | parity |
| `fastop` | skip op cookies on this channel | parity |
| `private` | global `+o` does not imply access; hidden from botnet views; owner-only to set | parity |
| `autoop` | voice-role bots also auto-op users with op access | parity |
| `floodban` | ban (per ban-type) in addition to kicking on pub/notice/ctcp/bytes floods | parity |
| `dynamicexempts` / `-userexempts` | exempt-list analog of bans | parity |
| `dynamicinvites` / `-userinvites` | invite-list analog of bans | parity |

`bitch` enforcement uses multiple randomized methods (deop victim, kick
victim, kick opper, deop opper — randomized per event) so patterns
can't be predicted (`wraith:src/mod/irc.mod/mode.cc:595-621`).

### 7.2 Channel settings — full set

Protected modes/key/limit/topic (`chanmode { +ntk key l limit }`,
`topic`); `groups`; `limit` (auto-limiter raise); `fish-key` (incl.
`rand`); `ban-time`/`exempt-time`/`invite-time` (0 = permanent);
`caps-limit` (%), `color-limit` (control-code count);
`closed-ban`, `closed-invite`, `closed-private`, `closed-exempt`
(none/op/voice);
`voice-moderate` (+m and devoice instead of kick), `voice-non-ident`;
deflag response policies `bad-cookie`, `manop`, `mdop`, `mop`, `revenge`
(each `ignore|deop|kick|delete|react`, default `revenge=react`);
`knock` (none/op/voice/user); `flood-exempt` (none/op/voice);
`flood-lock-time`; `auto-delay`; `ban-type` 0–29 (nick!user@host shaping
variants incl. digit-masking forms); `homechan-user` (none/voice/op);
`protect-backup`; the flood family — `flood-chan`, `flood-bytes`,
`flood-ctcp`, `flood-join`, `flood-kick`, `flood-deop`, `flood-nick`,
and mass-variants `flood-mpub`, `flood-mbytes`, `flood-mctcp`,
`flood-mjoin` (all `N:T` pairs, `*` wildcard to set all at once).

All values, defaults, and validation bounds match wraith
(`wraith:src/mod/channels.mod/chanmisc.cc:1152-1176`).

- **[parity]** The **`default` pseudo-channel**: modify `default` and
  every subsequently added channel inherits; existing channels override
  per-setting. `chanset *` applies fleet-wide (owner-only).
- **[parity]** Channel add/remove propagates net-wide (`+chan`/`-chan`
  semantics) with per-channel `addedby`/`addedts` bookkeeping.
- **[parity]** **Staggered operations**: slowjoin/slowpart with per-bot
  jitter (±25%, ≥10s spacing) for gradual channel entry/exit.
- **[parity]** Mask management: global + per-channel ban/exempt/invite
  lists with reasons (≤307 chars), `%XdXhXm` expiry suffixes, `*reason`
  sticky prefix, sticky masks re-enforced on removal, 60s expiry sweep,
  exempts retained while still matching an active ban, server-set mask
  inventory, active-time display, numeric reference removal.

### 7.3 Channel runtime behavior

- **[parity]** Join bring-up: MODE/WHO(WHOX)/TOPIC/ban+exempt+invite
  enumeration with `+e`/`+I` throttling; active flag on end-of-WHO;
  immediate `recheck` when opped else op request when an opped bot
  exists; error numeric recovery (403/405/471/473/474/475/478/442) with
  banlist-full lockdown.
- **[parity]** Mode enforcement: deop `+d` users, bitch sweeps, ban
  enforcement kicks, self-ban bounce, protection of protected modes/key/
  limit/topic, server-mode bounce, key fights, sticky-mask re-add,
  non-chanop mode-source desync kicks, fake-op detection.
- **[parity]** **Netsplit handling**: split detection from quit patterns,
  split members retained for `wait-split` then purged, split-aware
  cycling when bot ops are split-stranded, op-request coordination
  preferring same-server bots.
- **[parity]** KNOCK (710) handling with per-channel knock policy and
  invite of eligible users; INVITE acceptance with flood guard.
- **[parity]** Home channel concept (`homechan` + `homechan-user`
  privileges, `bewm` secure-invite flow).
- **[parity]** Lonely-channel cycling; `check-should-cycle` when bot ops
  are split-reduced; coordinated `.down`/`.cycle` fleet ops.

## 8. Flood & Abuse Protection

- **[parity]** Per-user channel floods: pub (chan), notice, CTCP, bytes
  (byte-count), join, nick, kick, deop — each `N:T`; punishments
  escalate per type: kick, devoice-under-moderation, quickban + timed
  mask, kick of join-after-flood-start, deflag events.
- **[parity]** **Mass (channel-wide) floods**: mpub/mbytes/mctcp/mjoin
  thresholds trigger `+mi` lockdown for `flood-lock-time`, then unlock;
  ops exemptable via `flood-exempt`.
- **[parity]** Private floods to the bot: msg/notice/ctcp rates with
  auto-ignore (`*!*@host`) for `ignore-time`; CALLERID (`+g`) drone
  defense with auto-ACCEPT of known users; avalanche (control-char
  bombs) detection and punishment.
- **[parity]** **Caps and color offenses**: percentage caps-limit and
  color-code color-limit with kick/devoice punishment.
- **[parity]** Deop/kick/revenge floods with `do_protect` escalation
  (auto-set bitch/botbitch/+backup on threshold).
- **[parity]** Flood exemptions: `+x` users, ops/voices per
  `flood-exempt`, masters for deop/kick classes, bots always.
- **[parity]** **Auto-limiter**: limit = members − split + `limit-raise`,
  hysteresis band to avoid flapping, only when needed (limit-role bot),
  raised on get-in and floods.

## 9. Multi-Bot Coordination

- **[parity]** **Role assignment**: opped, linked bots divide channel
  labor — voice, flood, op, deop, kick, ban, topic, limit, resolv,
  revenge, chanmode, protect, invite — each with a target count
  (`wraith:src/flags.cc:41-55`); round-robin assignment with wrap
  preservation; rebalance every 10s and on membership events; role
  state shared via the net for coherent action.
- **[parity]** **Op requesting** (`gi o`): opless bot requests ops from
  opped linked bots; anti-hijack verification (random channel member
  nick+userhost must match the responder's view; same network; equal
  non-split member counts); prefers bots ≤2 hops away; rate-limited
  (`op-requests`); `op-bots` cap; lag-aware suppression.
- **[parity]** **Get-in coordination** (`gi i`): invite/key/limit
  assistance when locked out (471/473/474/475): probabilistic responder
  election (`in-bots`), limit raise, ban removal for the requesting
  user, key relay (`gi K`).
- **[parity]** **Mass-mode coordination** (`mr`): distributed `.mmode` —
  the hub computes per-bot mode-line shares (bots/alines/slines/
  overlap options), including interleaved `+o`/`−o` mixing for take.
- **[parity]** **`+take`**: shuffled bot-op and non-bot-deop lists,
  randomized mode-line interleaving to disguise the sweep, floodless
  burst allowance, followed by closed+bitch enforcement.
- **[parity]** Takeover defenses: mass-deop (≥3) and mass-op (≥3)
  detection with protect-role kicks, deflag events (deop/kick/delete/
  react policies), manual-op (`manop`) discipline with warnings,
  `fight-threshold` netfight escalation, revenge kicks/bans for actions
  against bots, **no exemptions for anyone** (incl. owners) on
  manual-op in strict channels — parity with wraith's signature
  behavior (`wraith:FEATURES.md:47`).
- **[parity]** Killed-bot escalation (`kl`): hub counts dead bots,
  at `kill-threshold` sets `+closed +bitch +backup` fleet-wide.
- **[parity]** Hub-side channel governance: `check-should-close`
  (hub-count threshold vs leaf limit closes channels defensively).

## 10. Users, Flags & Access Control

### 10.1 Global user flags (letters preserved)

| Flag | Meaning | Implication |
|---|---|---|
| `a` | admin — shell/fleet/config control | implies `n` |
| `n` | owner — botnet control | implies `m` |
| `m` | master — user control | implies `o` |
| `o` | op — full console/command access | — |
| `i` | hub console access | implies `j` |
| `j` | leaf console access | — |
| `p` | console chat participation | requires `i`/`j` |
| `O` | auto-op (no auth required) | implies `o` |
| `d` | never op | — |
| `k` | auto-kick | — |
| `q` | quiet (devoice) | — |
| `v` | auto-voice | — |
| `x` | flood-exempt | — |
| `w` | wasop-test | — |

### 10.2 Bot flags

`c` channel hub (serves IRC auth), `B` backup bot, `u` update hub,
`r` resolv role, `l` limit role, `y` voice role, `f` flood role; hub
status via `hub-level` (999 = leaf).

### 10.3 Per-channel user flags

`d k o q v x w` (+ `O m n` allowed per-channel); `+private` channels
require explicit per-channel access; privilege visibility restrictions
(lower users can't see/higher users' records).

### 10.4 Records & matching

- **[parity]** Handles ≤30 chars; multiple wildcard hostmasks per user;
  **CIDR hostmasks** (`*!*@10.0.0.0/8`) with same-family validation;
  best-match scoring; comma→`?` normalization; bot link addresses.
- **[parity]** Per-user: comment, info lines (global + per-channel with
  `@`-locked form), laston (time + place, shared hub-ward), added/
  modified provenance, SET key-value entries, stats (logins/ops),
  per-command passwords (cmdpass, hash-synced across the net),
  groups membership.
- **[parity]** Notes: user-to-user across the net (`user@bot` routing,
  450-char cap, `via <chan>` addressing, delivery to online sessions);
  expiry and listing.
- **[modernized]** Passwords: Argon2id (replaces salted-SHA1); secure
  password generation (`newpass rand`); password policy checks;
  per-command passwords retained (hash-shared). Password-based
  authentication only — no second factor in the core.
- **[modernized]** **Identity model — nickname agnostic**: login
  identity = unique case-normalized **e-mail**; the handle remains the
  canonical internal id (flags, notes, audit, botnet share),
  admin-renameable net-wide; **registered nicks** are a per-account
  list the user manages themselves. IRC recognition still works via
  hostmasks (incl. nick+host forms).
- **[parity]** Identity switch (`su`) with target-password requirement
  for non-owners; handle renaming (net-wide, collision-checked).
- **[modernized]** Hostmask self-management moves to the web profile:
  `clearhosts`/`+host`/`-host` semantics with wraith's
  self-restrictions (parity rules), CIDR allowed, per-account mask
  cap, audited.
- **[parity]** **Deflag automation**: abuse events (bad cookie, manual
  op, mass deop/op, revenge triggers) automatically strip flags per
  channel policy (`ignore/deop/kick/delete/react`).
- **[modernized]** Permanent master admin/owners: hub-config-defined
  e-mail + Argon2id hash, permanent and undeletable (replaces
  wraith's binary-embedded permanent owner list — same semantics,
  sane storage).
- **[parity]** IRC-side auth sessions: challenge-response (modernized to
  HMAC-SHA256), 60s idle expiry, in-channel and `/msg` command paths,
  bad-response long ignore, `auth?` discovery, unauth.

## 11. Console, Chat & Messaging

- **[modernized/parity]** The **web console** is the partyline:
  numbered channels (0 = main; <100000 shared across the net; ≥100000
  local-only), join/part/away/idle/nick semantics, cross-net messaging,
  comma-prefixed master messages, console flag masks (one-letter log
  classes `m p j k c o b r x e g u s d w v t h`), output preferences
  (strip codes b/c/r/u/a/g/*, color mode, echo, paging length), login
  display options (banner/bots/channels/whom), motd.
- **[parity]** `.whom`-style net-wide who with channel membership,
  idle/away, admin markers; `whois` with flag display, hostmasks,
  laston, stats, bot addresses/versions.
- **[parity]** Botnet notices (broadcasts to consoles), log forwarding
  from leaves to hubs (`lo`).
- **[parity]** Traffic statistics: per-class (IRC/botnet/console/
  transfer) byte counters, today + lifetime, daily rollover, formatted
  display.

## 12. Command Surface

Wraith's ~115 DCC commands map to the union of: **web UI forms/pages**,
**REST API**, **web console REPL**, and (where IRC-appropriate)
**in-channel / `/msg` commands**. Flag requirements are identical to
wraith's (`global|channel` flag pairs). Grouped mapping:

| Category | Wraith commands → Egregore surfaces |
|---|---|
| User admin | `+user -user +host -host clearhosts chattr chhandle chpass chsecpass nopass newpass secpass handle su match matchbot userlist whois comment addline groups cmdpass` → web Users pages + API + console; `su` console-only |
| Channel admin | `+chan -chan chanset chaninfo +ban -ban bans +exempt -exempt exempts +invite -invite invites stick unstick +chrec -chrec chinfo info cycle down checkchannels slowjoin slowpart channels` → web Channels pages + API + console; `info` also via IRC |
| IRC ops (auth-gated, IRC or web) | `op deop voice devoice kick kickban act say topic invite getkey reset resetbans resetexempts resetinvites find swhois iop play mmode mop msg release nick` → in-channel/`/msg` + web Ops page |
| Server control | `jump servers clearqueue dump umode setkey keyx` (dump/umode admin-only) → web Server page + console |
| Botnet ops | `link unlink bots downbots bottree trace lagged whom boot relay chaddr hublevel uplink newleaf newhub botjump botmsg botcmd botset botnick botserver botversion net* (netw netps netlast netcrontab netnick netserver netversion netlag netrelease) timesync botlink version` → web Botnet pages + API + console; `botcmd` mass-target semantics (`* ? & %group`) preserved with dangerous-command blocklist |
| Lifecycle | `die restart rehash reload save backup update suicide conf crontab netcrontab exec w ps last dns` → web Admin pages (auth-gated, audited); `exec` shell execution restricted to admins and disabled on leaves except permanent owners (parity); `suicide` → audited decommission flow |
| Console/UI | `chat me away back quit echo strip page color fixcodes login console motd about help nohelp status dccstat debug timers traffic uptime who whoami whois whom channels randstring hash md5 sha1 sha256 encrypt decrypt encrypt_fish decrypt_fish test` → web console equivalents; hashing/crypto utilities remain console commands |
| State/settings | `set botset alias` (+/-/list list management) → web Settings pages + console; aliases engine retained (default alias pack: `bc→botcmd`, `op→botcmd ? op`, etc.) |

- **[parity]** Command aliases: user-definable, permanent-owner managed,
  expanding to arbitrary commands with arguments; configurable command
  prefix from hub config (`dccprefix`, default `.` — wraith dcc-prefix
  parity) for the console REPL and in-channel commands.
- **[parity]** Per-command passwords (cmdpass) on sensitive commands.
- **[parity]** `/msg` command set with configurable trigger words:
  `auth? auth +auth unauth ident invite op pass release bewm`.
- **[parity]** In-channel commands with configurable prefix
  (`auth-prefix`), gated by the auth system.

## 13. Settings Reference (runtime `set` surface)

Carried over with identical names, defaults, bounds, and per-bot
override semantics (global default → per-bot `botset`), synchronized
hub→leaves, persisted in the state store:

`alias`, `altchars`, `auth-chan`, `auth-key` (now feeds HMAC), `auth-
obscure`, `auth-prefix`, `callerid`, `cloak-script`, `close-threshold`,
`dcc-autoaway` (console idle), `deaf`, `fight-threshold`, `fish-auto-
keyx`, `fish-paranoid`, `flood-callerid`, `flood-ctcp`, `flood-msg`,
`groups`, `homechan`, `ident-botnick`, `in-bots`, `irc-autoaway`,
`jupenick`, `kill-threshold`, `lag-threshold`, `manop-warn`, `motd`,
`msg-ident`, `msg-invite`, `msg-op`, `msg-pass`, `msg-release`,
`msgburst`, `msgrate`, `nick`, `notify-time`, `op-bots`,
`op-requests`, `rbl-servers` (shuffled list), `realname`,
`server-cycle-wait`, `server-port`/`server-port-ssl` (per-scheme
default ports), `servers` (single runtime pool with per-entry TLS —
wraith's four-list split and `server-use-ssl` toggle collapsed; seeded
from leaf config, §5), `usermode`, `wait-split`.

Dropped (binary-config era): `link_cleartext` (SSH only — no cleartext
mode exists), `oidentd` (replaced by standard system ident practices),
`hijack`/`promisc`/`trace` policies (shared-shell opsec — dropped with
that threat model, §3).

## 14. Operations & Reliability

- **[parity]** **State lifecycle**: hub writes state on change
  (debounced) + half-hourly + on shutdown; backup at midnight; `~`
  previous-generation backup; `save`/`reload`/`backup` commands.
- **[parity]** **Fleet updates**: one command from the hub deploys a new
  version to every leaf; leaves verify, self-replace, re-link, and
  re-sync state (§ARCHITECTURE 11); version matrix visible in the web
  UI; forced re-offer per bot (`.bupdate` semantics).
- **[parity]** **Watchdog**: optional auto-restart (systemd unit or
  crontab entry installable by the binary); health signals: IRC
  connectivity, uplink connectivity, supervision stability.
- **[modernized]** **One-command leaf launch**: `egregore -c
  config.json` starts and supervises every bot declared in the config
  (nick, vhost, ircname each), one process per bot — wraith's
  spawnbots convenience without the binary packing (§ARCHITECTURE 7.1).
- **[new]** **Client config generator**: `egregore gen-leaf-config`
  (hub-side CLI) and the web enrollment wizard emit ready-to-ship
  leaf configs with hub host keys populated and leaf keypairs
  generated (§4).
- **[parity]** Logging discipline: per-class console flags,
  duplicate-suppression, hub timestamp normalization via timesync,
  leaf→hub log forwarding, error escalation to owners' consoles.
- **[parity]** Debug surfaces: timers inventory, connection table, DNS
  resolver state and cache with flush, role assignments, socket
  statistics, per-link traffic and lag.
- **[parity]** DNS: async resolver with TTL cache, A+AAAA concurrency,
  reverse lookups for hostmask matching (`+r` resolv role), `/etc/hosts`
  awareness; DNS debug dump.
- **[parity]** `status`/`uptime`/`traffic`-style introspection pages.
- **[new]** Structured JSON logs, Prometheus metrics, health endpoints
  for load balancers/orchestrators.
- **[modernized]** Restart semantics: leaves do not part channels across
  restarts (rejoin silent), IRC session state (nick/jupe state, 005
  cache, channel snapshots) rebuilt from the hub; hub state durable.

## 15. Dropped / Changed from Wraith

| Wraith feature | Disposition |
|---|---|
| Binary-embedded encrypted config, pack.cfg, garble, self-MD5, `-C` editor, `.conf` live binary editing | **Dropped** — JSON config files; the attack surface (self-modifying executables) is the point of removal |
| Multi-bot-per-binary, spawnbots, localhub | **Replaced** — one JSON config + `egregore -c` launches a supervised process per bot; no binary packing, no localhub |
| Telnet partyline, DCC chat, CTCP CHAT listeners, relay ports | **Dropped** — web console over TLS |
| transfer.mod DCC engine | Internal-only in wraith (userfile/binary transfer); replaced by SSH subsystems |
| compress.mod | Dead code in wraith (not compiled); not carried |
| TCL stub | Not carried |
| Anti-tamper opsec suite (ptrace, promisc, `last`, pid clone, SIGCONT hijack) | **Dropped** — shared-shell threat model; VM/container deployment makes host isolation the platform's job |
| `link_cleartext` | Dropped — SSH only |
| Salted-SHA1, MD5 auth hash, AES-ECB, FiSH-blowfish userfile encryption | Replaced by Argon2id, HMAC-SHA256, AES-GCM (§3) |
| identd probing on inbound bot connects | Dropped — SSH keys prove identity |

## 16. Non-Goals

- Scripting language / runtime plugin loading.
- Human file-transfer services.
- Services-mode operation (ChanServ replacement at network scale).
- Backwards compatibility with the wraith wire protocol or userfile
  format (a one-shot migration importer is a maybe-later).

---

**Maintenance note:** this document is the feature-parity contract. Every
OpenSpec change proposal that adds or alters a feature must reference the
section here it supersedes.
