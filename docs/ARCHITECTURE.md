# Egregore — Architecture

Version 0.1 (design draft) · 2026-12-23

This document defines the complete architecture of Egregore: a hub-and-leaf
IRC bot network written in Rust, achieving feature parity with
[wraith](../../artifacts/wraith) (itself an eggdrop 1.6.12 descendant)
while replacing wraith's connectivity, security, hub/member
communications, and management planes with modern equivalents.

Companion document: [FEATURES.md](FEATURES.md) — the complete feature set
with acceptance-level detail. File/line references of the form
`wraith:src/...` point into the vendored reference source.

---

## 1. Purpose and Scope

Egregore guards IRC channels around the clock with a coordinated fleet of
bots. One **hub** (or a small set of hubs) holds all authoritative state
and all management surfaces; **leaves** are IRC-facing drones that receive
state from the hub and execute channel policy. Humans manage the fleet
through a TLS web interface; bots communicate with each other over SSH.

In scope:

- IRC channel management feature parity with wraith.
- SSH-based hub↔leaf transport with public-key enrollment.
- TLS web management interface replacing the telnet partyline/DCC.
- File-based configuration replacing wraith's binary-embedded config.
- Fleet-wide signed binary updates.
- IPv4/IPv6, Linux/macOS/BSD, single static binary per role.

Out of scope (explicit non-goals):

- TCL/scripting language support (wraith dropped it; we do not reintroduce
  it). Extension is via Rust plugins compiled in, considered later.
- DCC chat / file area for human users (wraith already removed filesys;
  DCC chat is replaced by the web console).
- Running as IRC services or a bouncer.

## 2. Design Goals

1. **Parity where it matters.** Every IRC-facing behavior wraith has
   (mode enforcement, takeover defense, floods, roles, cookies, bans,
   DNSBL...) is reimplemented. See FEATURES.md §3–§14.
2. **Secure by default.** No plaintext management. No secrets in
   binaries. Leaves accept zero inbound connections. Keys, not passwords,
   authenticate machines; Argon2id passwords authenticate humans.
3. **Never panic.** All input (IRC lines, SSH frames, config, userfiles,
   HTTP) is untrusted. The process must survive any input. See
   CONTRIBUTOR.md for the enforcement regime.
4. **Simple to operate.** One binary, JSON config, systemd-friendly,
   one-command enrollment, one-command fleet updates, structured logs.
5. **Debuggable.** The botnet wire protocol is human-readable; state is
   inspectable; every subsystem exports diagnostics.

## 3. System Overview

```
                              ┌──────────────────────────────────────────┐
                              │                  HUB                     │
                              │                                          │
   Admins ── HTTPS/TLS ──────►│  ┌────────────┐   ┌───────────────────┐  │
   (browsers, REST API)       │  │  Web plane │   │   State plane     │  │
                              │  │  axum+TLS  │   │ userfile store,   │  │
                              │  │  REST + WS │   │ masks, settings,  │  │
                              │  └─────┬──────┘   │ audit log         │  │
                              │        │          └─────────┬─────────┘  │
                              │  ┌─────▼────────────────────▼─────────┐  │
                              │  │           Core (tokio)             │  │
                              │  │  event bus · supervision · RBAC    │  │
                              │  └─────▲─────────────────────────────┘  │
                              └────────┼────────────────────────────────┘
                                       │ SSH server :4488 (configurable)
                    authorized_keys    │ channel 0: tandem control protocol
                    (ed25519 per bot)  │ channel 1: state sync (userfile)
                                       │ channel 2: binary update stream
        ┌──────────────────────────────┼──────────────────────────────┐
        │                     outbound-only SSH clients                │
   ┌────┴─────┐                  ┌─────┴────┐                  ┌──────┴───┐
   │  LEAF A  │                  │  LEAF B  │                  │  LEAF C  │
   │ core+IRC │                  │ core+IRC │                  │ core+IRC │
   └────┬─────┘                  └─────┬────┘                  └──────┬───┘
        │ IRC (6667/6697 TLS)         │                               │
        └───────────────┬─────────────┴───────────────────────────────┘
                        ▼
                   IRC network
```

Four planes:

| Plane | Endpoints | Protocol | Trust |
|---|---|---|---|
| **IRC plane** | leaves ↔ IRC servers | IRC (RFC1459 + extensions), TLS optional | Fully untrusted |
| **Botnet plane** | leaves → hub (outbound only) | SSH-2, then tandem/2 line protocol in channels | Hub verified by pinned host key; leaf verified by `authorized_keys` |
| **Management plane** | admins → hub | HTTPS (TLS 1.3), REST + WebSocket console | e-mail + Argon2id password, RBAC by flags |
| **Update plane** | hub → leaves (over botnet) | Signed artifact stream over SSH channel | Ed25519 release signature, pinned release key |

## 4. Roles and Topology

### 4.1 Hub

- Never connects to IRC (parity with wraith).
- Runs the SSH server (default port 4488) accepting leaf connections.
- Runs the web management interface (default port 8443, TLS required).
- Owns the **authoritative userfile**: users, flags, hostmasks, channels,
  channel settings, global/channel masks (bans/exempts/invites/ignores),
  per-bot settings, notes, groups, audit log.
- Distributes state to leaves on link and incrementally thereafter.
- Serves signed binaries for fleet updates.

### 4.2 Leaf

- Connects to IRC; executes channel policy.
- Holds state in memory only — persists nothing but its own keypair,
  config file, and pinned hub host key (parity with wraith's "leaf bots
  save no files locally").
- Initiates exactly one kind of inbound-trusting connection: an outbound
  SSH session to its configured hub list. Listens on no ports
  (no telnet, no relay, no DCC chat listener).

### 4.3 Hub redundancy and hub levels

Wraith's hublevel concept is retained: each bot record carries a
`hub_level` (999 = leaf; lower = higher tier). Leaves configure an
ordered hub list (primary, then backups). Failover: on primary
connection loss, walk the list with exponential backoff and jitter.
Two hubs may be linked to each other (hub↔hub tandem) to mirror state;
exactly one is authoritative at a time (lowest hub level wins; ties are
broken by a configured priority). Full multi-master state merging is a
future extension — see §17.

### 4.4 Bot groups

Bots may belong to named groups (`main` by default); channels select
which groups join them (`groups { }` channel setting) and fleet-wide
commands can target `%group`. Parity with wraith groups.

## 5. Technology Stack

| Concern | Choice | Rationale |
|---|---|---|
| Language | Rust (edition 2021+, MSRV policy: latest stable − 2) | Memory safety, fearless concurrency, no panics by construction |
| Async runtime | tokio | Mature, ecosystem standard, fits many-connection event model |
| SSH | russh (server + client) | Pure-Rust SSH-2; channels/subsystems give us multiplexing |
| SSH keys | ed25519 (required; RSA/ECDSA rejected by default) | Small keys, fast auth, modern |
| TLS (web + IRC) | rustls (tokio-rustls) | Pure Rust, no OpenSSL linkage; sensible defaults |
| HTTP | axum | tokio-native, typed extractors, first-class WebSocket |
| Templates | askama (compile-time) | No runtime template panics/injection class |
| IRC parsing | own `irc` crate in-workspace | The protocol quirks (005 negotiation, penalty math, burst rules) demand bespoke handling |
| DNS | hickory-resolver (async) | Parity with wraith's hand-rolled async resolver, without the hand-rolling |
| Password hashing | argon2 crate (Argon2id) | Replaces wraith salted-SHA1 |
| Serialization | serde; JSON (config), postcard (wire payloads where needed) | Deterministic, compact |
| State at rest | AES-256-GCM via the `aes-gcm` crate, key from config secret via HKDF-SHA256 | Parity: userfile encrypted at rest |
| Logging | tracing + tracing-subscriber (JSON + human formats) | Structured, level-per-subsystem (replaces wraith console flags) |
| CLI | clap | Subcommands: run/enroll/keys/verify/version |
| Static builds | musl targets for Linux | Single-file deploy parity with wraith's one-binary model |

The dependency policy is conservative: no crate with an unmaintained RLS
alert, and every dependency must build with `--deny warnings` under our
lint set.

## 6. Workspace Layout

```
egregore/
├── Cargo.toml              # workspace
├── crates/
│   ├── egregore-core/      # shared domain types: errors, flags, masks,
│   │                       #   handles, hostmask/CIDR matching, tandem codec
│   ├── egregore-store/     # userfile model, state store, atomic persistence,
│   │                       #   encryption at rest, share/delta engine
│   ├── egregore-irc/       # IRC client: connection, 005 negotiation, queues,
│   │                       #   nick management, penalty/burst scheduler
│   ├── egregore-channels/  # channel engine: members, modes, enforcement,
│   │                       #   floods, limiter, cookies, roles, bans/DNSBL
│   ├── egregore-botnet/    # tandem/2 protocol: link state machine, routing,
│   │                       #   keepalive, remote execution, share driver
│   ├── egregore-ssh/       # russh server (hub) + client (leaf), enrollment,
│   │                       #   host-key pinning, channel multiplexing
│   ├── egregore-web/       # axum app: authn/authz, REST API, WebSocket
│   │                       #   console, templates, static assets
│   └── egregore-updates/   # artifact signing/verification, self-replace
├── src/
│   └── main.rs             # binary: CLI parsing, role bootstrap, supervision
├── config/                 # example JSON configs (leaf, hub)
├── docs/                   # this tree
└── openspec/               # specs & change proposals
```

Dependency direction is strictly downward: `main` → feature crates →
`core`. `channels` and `botnet` do not know about `web`/`ssh`; they
communicate through `core` event types. No cyclic crate graphs.

## 7. Process and Runtime Model

### 7.1 One binary, one flag, two roles

`egregore` is a single binary; `-c <config.json>` selects the config and
implies `run`:

```sh
egregore -c /etc/egregore/leaf.json    # member bots (leaf launcher)
egregore -c /etc/egregore/hub.json     # hub
```

The role is inferred from the config's shape (§15): a `bots` array makes
it a **leaf launcher**; hub fields (`ssh_listen`, `web_listen`, ...)
make it a hub.

**Leaf launcher semantics.** A leaf config may declare several bots
(nick, vhost, ircname each) so one command brings up the whole set —
wraith's spawner convenience — but every bot still runs as its **own
supervised child process**. The launcher reads the shared config and
supervises children (start, restart-with-backoff, signal forwarding,
graceful stop); it shares no state with them. There is no
multi-bot-in-one-process mode and no localhub unix socket: wraith
packed bots into one mutated executable because shells were scarce —
we keep the one-command ergonomics and drop the binary surgery
(§16).

### 7.2 Supervision tree

tokio task tree, mirroring Erlang-style supervision:

```
root supervisor
├── hub role:  [ssh-listener] [web-server] [state-store] [share-engine]
│               [update-distributor] [housekeeping]
└── leaf role: [ssh-uplink] [irc-client] [channel-engine] [auth-engine]
                [housekeeping]
```

- Every task is `tokio::spawn`ed with a restart policy (bounded
  exponential backoff, reset after sustained health).
- Tasks communicate over `tokio::sync::mpsc` event buses and
  `watch` channels for shared snapshots (net topology, IRC status).
- A task crash-restart is **logged at ERROR with a backtrace-style span
  trace** and counted; restart storms (N within M) trigger a dump of
  diagnostics and a controlled global degrade (keep IRC links, stop
  taking actions that could be wrong on stale state), never an exit.
- Graceful shutdown on SIGTERM: write userfile (hub), part nothing
  (leaves keep channels through restarts — parity with wraith restart
  semantics), close SSH/Web listeners, flush logs, exit 0.

### 7.3 Timers

tokio intervals per subsystem (1s core tick, per-channel sweeps, keepalive
pings, expiry sweeps for masks/ignores/auth sessions, state backup at
midnight, traffic counter rollover at 03:00 — parity with wraith's timer
inventory). Repeaters recompute their next fire from `now`, never
accumulate catch-up bursts after clock jumps or suspend/resume
(`wraith:src/egg_timer.cc` learned this the hard way; we keep the lesson).

### 7.4 Watchdog / auto-restart

Optional (default on for leaves): the process re-execs itself if the
supervision tree declares the bot unhealthy ( IRC socket wedged and
reconnect budget exhausted, state desync beyond repair). An
`--install-watchdog` flag writes a systemd unit or crontab entry,
preserving wraith's autocron convenience for non-systemd shells.

## 8. Network Architecture

### 8.1 Leaf↔hub SSH transport (the botnet plane)

**Enrollment (adding a new leaf):**

1. On the leaf: `egregore enroll` generates an ed25519 keypair
   (`/var/lib/egregore/keys/leaf.ed25519`, 0600), writes a leaf config
   skeleton referencing it (§15.1), and prints the public-key line for
   the hub's `authorized_keys`.
2. The admin appends the public key to the hub's
   `authorized_keys` (OpenSSH format, one key per line; the key comment
   must equal the bot's handle). The hub hot-reloads the file on change
   and on each new connection — no restart.
3. The admin creates the bot's user record (`+user <handle>` with bot
   flags, address/role) via web UI or REST.
4. The leaf connects; the hub maps verified key → handle → user record;
   mismatched/unknown keys are rejected and logged with the key
   fingerprint.

**Config generator.** `egregore gen-leaf-config` (run on the hub) and
the web enrollment wizard automate steps 1–3: they read the hub's own
public host key, generate a fresh leaf keypair, and emit a complete
leaf config JSON with `hostkey`, `host`, and `port` populated (leaf
key written alongside at `0600`). The wizard additionally appends the
public key to `authorized_keys` with the chosen handle as the comment
and creates the bot user record — leaving only file distribution to
the operator. The CLI variant performs the authorized_keys append
with `--authorize` and can template a whole `bots[]` array from
`--nick a --nick b ...`.

**Identity scope (amended during implementation):** the SSH session
authenticates the **leaf**, not each bot — one keypair per leaf config
(`privkey`/`privkey_path`), with the authorized_keys comment equal to
the leaf's `handle` (config field; defaults to the short hostname).
Individual bots declared in `bots[]` announce themselves on the tandem
channel during the version handshake (`add-tandem-protocol`). This
resolves an earlier spec inconsistency ("one keypair per bot") with
the single-`privkey` leaf schema.

There are no bot passwords on the wire, no shared salt material, and no
compile-time secrets — everything wraith needed its binary-embedded
`SALT1/SALT2` and `enclink` negotiation for is provided by SSH itself.

**Connection lifecycle:**

- Leaf dials hub (ordered hub list), verifies the hub host key against
  the pinned key in its config (`known_hosts` semantics). Unknown or
  changed host key = hard fail + loud log (no TOFU).
- Leaf authenticates with its key. Hub enforces: key → handle mapping,
  one live session per handle (second session displaces the first with
  a logged reason — parity with wraith's restructure behavior).
- SSH transport policy (both directions, non-negotiable in code):
  curve25519-sha256 kex, aes256-gcm@openssh.com or
  chacha20-poly1305 ciphers, ed25519 host/user keys, no password auth,
  no agent/X11/pty forwarding, no port forwarding.
- Keepalive: SSH-level keepalives every 30s plus tandem `pi/po`
  application pings (§8.2) with RTT tracking per link.

**Channels multiplexed on the single SSH session:**

| Channel | Purpose |
|---|---|
| `tandem` (session channel) | Control protocol — topology, chat/console relay, remote commands, share deltas |
| `egregore-sync@egregore` (subsystem) | Bulk userfile streaming on link and on full resync |
| `egregore-update@egregore` (subsystem) | Signed binary transfer during fleet updates |

One TCP port. Parity with wraith's "no extra ports needed for userfile
sharing", now also covering updates (wraith needed DCC for binaries).

### 8.2 Botnet control protocol — tandem/2

A line-oriented protocol carried inside the `tandem` SSH channel.
Framing: UTF-8 lines terminated by `\n`, max line 8 KiB (oversized lines
are dropped and logged; SSH makes base64 framing unnecessary). Integer
arguments are decimal (base64 packing from `wraith:src/tandem.h` is
retired — it existed to dodge telnet mangling).

Semantics are inherited from wraith's tandem table
(`wraith:src/botcmd.cc`), with the crypto-negotiation family deleted
(SSH made it redundant) and the wraith zapf-buried bot-to-bot IRC
coordination messages promoted to first-class codes:

| Code | Purpose (carried from wraith unless noted) |
|---|---|
| `v` | version handshake (buildts, commit, feature flags, role) |
| `tb` | identity assertion (this-bot nick) |
| `n` / `u` / `un` | new bot announced / link info updated / bot left |
| `el` | end-of-link burst |
| `pi` / `po` | keepalive ping/pong with RTT accounting |
| `ts` | timesync (hub clock reference) |
| `l` / `ul` / `r` | remote link request / unlink / reject-boot |
| `t` / `td` | traceroute request / reply |
| `c` / `a` / `pt` / `j` / `nc` / `aw` / `i` | console chat, actions, joins/parts, nick change, away, idle |
| `p` | user-to-user note delivery (`user@bot` routing) |
| `ct` | botnet notice broadcast |
| `w` | remote who/console listing |
| `cp` | per-command password hash sync |
| `lo` | leaf log forwarding to hub |
| `e` / `bye` | error / graceful disconnect |
| `rc` / `rr` | remote command execution / reply (RBAC-checked both ends) |
| `va` / `vab` | setting sync (directed / broadcast) |
| `s <sub>` | state share envelope (§8.3) |
| `sb <sub>` | update negotiation envelope (§11) |
| `si` | shell/OS info announcement |
| `gi` | **promoted** get-in coordination: op/invite/key requests with anti-hijack member verification (`wraith:src/mod/irc.mod/irc.cc`) |
| `mr` | **promoted** mass-mode fan-out for `.mmode`-style coordinated ops |
| `rn` | **promoted** nick release request |
| `kl` | killed-bot counter / lockdown escalation |
| `cjoin`/`cpart`/`cset`/`cycle`/`down`/`sj`/`sp` | channel fleet ops (join/part/settings/cycle/deop/slowjoin/slowpart) |

Anti-spoofing rule inherited verbatim: every routed message is checked
against the expected next hop for its claimed origin; mismatches are
dropped and rate-limit-logged (`fake_alert`, `wraith:src/botcmd.cc`).

**Topology routing.** Star-of-stars is the normal shape (leaves→hub;
optional hub↔hub links). The hub maintains the authoritative tree
(equivalent of wraith's `tand_t` table: via/uplink/share/version), and
`bots`/`bottree` views are exposed in the web UI.

### 8.3 State replication (userfile share)

Inherited model, modernized transport:

- **On link:** hub streams the full serialized state over the `sync`
  subsystem channel (postcard-framed, then an `s !` end marker on the
  tandem channel). Leaf validates schema version, atomically swaps its
  in-memory state, and reports readiness. Version mismatches are
  resolved by hub-side schema migration before send.
- **Runtime deltas:** every mutation on the hub (user added, flag
  changed, mask set, channel setting changed, ignore added...) emits a
  share delta (`s n`, `s k`, `s a`, `s +h`, `s +m`, `s cset`, ... —
  wraith's sub-command set) to connected leaves, **with a per-leaf
  replay journal**: deltas queued while a leaf is mid-resync are
  flushed after its `s !` (replaces wraith's `tandbuf` resync queues
  with the same 300s expiry semantics).
- **Conflict rule:** the hub is authoritative; leaves never mutate
  shared state except as explicitly delegated (per-bot `botset` values,
  bot OS info, laston updates flowing hub-ward). This mirrors wraith's
  shareout families (`shareout`, `shareout_prot`, `shareout_hub`).
- **Persistence:** only the hub persists state (§9).

### 8.4 Web management plane

axum behind rustls, TLS 1.3 required (TLS 1.2 disabled by default),
HTTP→HTTPS redirect disabled (no plaintext listener at all by default).
Certificate material comes from the hub config (`web_tls`: fullchain
PEM + key, §15.2), hot-reloaded on renewal; absent config, a
self-signed certificate is generated on first start and flagged in
the UI until replaced.

- **Authentication — e-mail + password (nickname agnostic):** accounts
  log in with a unique, case-normalized e-mail address and an Argon2id
  password. The account — not a nickname — is the identity: registered
  nicks and hostmasks are attributes of the account (§9.1), so nick
  changes never orphan flags, notes, or history. Password-based by
  design; no second factor in the core (§17 lists it as future work).
  Sessions are opaque tokens in `Secure; HttpOnly; SameSite=Strict`
  cookies, server side, with idle (60 min) and absolute (24 h) expiry;
  idle session re-auth is required for sensitive operations (flag
  changes, key management, fleet commands).
- **Bootstrap master admin:** the hub config carries `admin_email` plus
  `master_password` (plaintext, permitted only in a `0600` config —
  enforced at startup) or `master_password_hash` (Argon2id, via
  `egregore hash-password`); exactly one of the two. That account
  exists as a permanent, undeletable owner (`+an`) before any state
  does — the successor of wraith's statically-defined permanent owners.
- **Authorization:** the wraith flag system (`a n m o i j p` + channel
  flags) is reused verbatim as the RBAC model (§10, FEATURES §10).
- **Delegated channel administration:** channels support any number of
  operators (per-channel `+o`). Within a channel they op — and only
  there — an operator may view the channel and its users, add users
  (create a scoped account with e-mail + generated one-time password,
  or grant an existing account channel access), grant per-channel
  flags not exceeding their own, and manage voice (`+v`) assignments.
  Channel ops cannot grant global flags, touch channels they don't op,
  or escalate themselves. No open self-registration: accounts are
  created only by the master admin, owners/masters, or channel
  operators (scoped to their channel).
- **Surfaces:**
  - Server-rendered HTML (askama) for dashboards, forms, tables, and a
    self-service profile page (password, registered nicks, hostmasks).
  - REST API (`/api/v1/...`, JSON) mirroring every mutating operation,
    token-authenticated for scripts.
  - WebSocket console (`/console`): the partyline replacement — live
    log tail filtered by the user's console flags, console channels,
    botnet chat, note delivery, and a command REPL over the same
    command registry the web forms use.
- **Rate limiting** on login (per-IP and per-account e-mail buckets),
  lockout with audit entries (parity with wraith's bad-password
  60-minute ignore), and a security header set (CSP, HSTS, no
  framing).
- All management actions produce **audit log** entries (who, what,
  target, when, source IP) persisted with the state store.

### 8.5 IRC plane

Per-leaf IRC client (`egregore-irc`) implementing wraith's server.mod +
irc.mod behavior:

- Server pool with rotation, `server-cycle-wait` backoff, jump
  commands; per-entry TLS (`ircs://`) and IPv6 (`[...]`) in a single
  pool declared in config (§15.1); runtime `set`/`botset servers`
  overrides persist in state.
- `004`/`005` feature negotiation: MODES, NICKLEN, MONITOR, NETWORK,
  PENALTY, WHOX, DEAF, CALLERID, EXCEPTS, INVEX, CPRIVMSG, CNOTICE,
  MAXBANS/MAXLIST, CASEMAPPING — with ratbox/EFnet-tuned defaults and
  burst-window handling on connect (parity with
  `wraith:src/mod/server.mod/servmsg.cc`).
- Output scheduling: five priority queues (mode/server/help/play/cache)
  with 200ms dequeue tick, burst accounting, ircd penalty math,
  stackable-command fast-dequeue — the full wraith scheduler, since it
  is the difference between a bot that survives EFnet and one that
  floods itself off.
- Nick management: `jupenick` holding, BX-style rotate on collision,
  ISON/MONITOR regain with debounce, release commands.
- Untrusted-input posture: every IRC line is length-capped, validated,
  and errors are per-line; a poison line can at worst drop that line.

## 9. Data Model and Persistence

### 9.1 Domain objects

Direct parity with wraith's userfile model (`wraith:src/users.h`,
`src/userrec.cc`), modernized representation:

| Object | Fields (wraith heritage) |
|---|---|
| `UserRecord` | **e-mail** (unique, case-normalized login identity), handle (≤30 chars, canonical internal id, admin-renameable), **registered nicks** (per-account list, user-managed — nickname-agnostic identity), bot flag, global flags (u64 letter bitmask), hostmasks list, password (Argon2id), per-command password hashes (cmdpass), entries: comment, info lines, laston, added/modified (time+handle), SET (key-value botset), FFLAGS feature number, OS/shell info (bots) |
| `BotRecord` | = UserRecord with `bot = true`: address, hub level, uplink, groups, feature flags |
| `ChanUserRec` | per (user, channel): channel flags, laston, info line |
| `Channel` | dname/name, flags bitmask (§FEATURES 7.1), settings (floods, limits, deflags, ban-type...), protected modes/key/limit/topic, masks (ban/exempt/invite with expiry+sticky+reason+creator), groups, FiSH key, added-by/ts |
| `Mask` | kind (ban/exempt/invite/ignore), pattern (wildmatch + CIDR), optional expiry, sticky, reason, creator, activation tracking |
| `Setting` | global (`set` surface) and per-bot settings with the wraith inheritance rules (global default → per-bot override) |

Flag letters are kept identical to wraith (FEATURES §10) so that muscle
memory and documented procedures transfer.

### 9.2 Store (hub)

- Single authoritative state document, serialized with serde, **encrypted
  at rest** with AES-256-GCM; data key derived from a configured master
  secret via HKDF-SHA256 (the secret lives in the hub config, `0600`; it
  is the one thing an operator must protect — exactly one secret, by
  design, replacing wraith's scattered SALT1/SALT2/binary-password
  scheme).
- Writes are atomic (temp file + rename) with `fsync`; a `~` backup of
  the previous generation is retained (parity with wraith's
  `userfile~`), plus a daily timestamped backup rotation
  (parity with `backup_userfile` at midnight).
- Optional plaintext export/import for migration and inspection
  (`egregore export-state`, gated on the master secret).
- Leaves persist nothing but keypair + config + pinned host key.

## 10. Security Architecture

### 10.1 Threat model

| Threat | Mitigation |
|---|---|
| IRC hijack (stolen ops, fake bot modes) | op cookies (HMAC-SHA256, timestamps, per-bot replay counters, per-target hash chars) — parity scheme, modern primitive; member-verification on `gi` op requests |
| Network MITM on botnet | SSH-2 with pinned host keys; leaves refuse unknown/changed keys |
| Rogue leaf joining | `authorized_keys` allow-list; key↔handle binding; one session per handle |
| Credential stuffing on web UI | Argon2id, per-IP and per-account (e-mail) rate limits, lockout + audit |
| Privilege creep | flag hierarchy with implication rules (`a`→`n`→`m`→`o` sanity checks, parity with `wraith:src/flags.cc`), deflag automation for abuse events |
| Poison input (IRC/HTTP/SSH/config) | validation at every edge, no panics policy, per-line error isolation |
| Stolen state file | encryption at rest; key not stored alongside by default |
| Compromised update | detached Ed25519 signatures verified against a release key pinned in leaf config; hub compromise ≠ code execution on leaves |
| Session theft (web) | TLS-only, opaque server-side sessions, idle re-auth for sensitive ops |

### 10.2 Authentication and authorization matrix

| Principal | Authenticated by | Authorized by |
|---|---|---|
| Leaf bot | ed25519 key (SSH publickey) | `authorized_keys` + bot user record existence |
| Hub (to leaf) | pinned host key | — |
| Web user | e-mail + Argon2id password | global flags `a/n/m/o/i/j/p`; per-channel flags; channel ops: delegated grants within their channels only |
| IRC user (msg/in-channel commands) | challenge-response: bot issues 50-char challenge; client answers `HMAC-SHA256(secpass, challenge)` (replaces wraith's MD5-of-concat) — client scripts shipped for irssi/weechat/mIRC parity | same flag model, session expires after 60s idle (parity) |
| Remote command over botnet | originating bot identity (SSH-verified) + impersonated user's flags checked on the executing bot | `rc` allow-list of commands runnable remotely; dangerous commands (die/restart/suicide/fleet mass ops) require explicit opt-in |

### 10.3 Crypto inventory

| Use | Primitive |
|---|---|
| Botnet transport | SSH-2: curve25519-sha256, aes256-gcm / chacha20-poly1305 |
| Hub/leaf identity | Ed25519 (SSH keys) |
| Release signing | Ed25519 detached signatures |
| Human passwords | Argon2id (m=64 MiB, t=3, p=1 floor; tunable) |
| Web sessions | 256-bit random opaque tokens |
| IRC challenge-response | HMAC-SHA256 over per-account IRC secret |
| Op cookies | HMAC-SHA256 keyed per-channel-per-opper with timestamp + monotonic counter, base64 payload in a `-b` mode arg (same wire shape as wraith) |
| State at rest | AES-256-GCM, HKDF-SHA256-derived key |
| Optional FiSH | retained as optional module; DH1080 interop kept for parity |

Explicitly removed: compile-time SALT obfuscation, binary self-MD5
tamper checks, string garbling, plaintext bot passwords in the userfile,
AES-256-ECB anywhere, MD5/SHA-1 for anything security-relevant.

### 10.4 Secrets handling

- No secret ever appears in a log line; redaction filters cover
  hostmask-derived and password-adjacent fields.
- Web UI displays secrets (generated passwords, one-time reset tokens)
  exactly once; cmdpass hashes are write-only.
- Config files are `0600`, owned by the service user — enforced at
  startup whenever the file contains key material (an inline
  `privkey`) — and `egregore` refuses to run as root (parity with
  wraith's root refusal).

## 11. Fleet Updates

Parity goal: "a botnet can be updated with one command", minus the
crypto weakness of shipping raw binaries over a link keyed by static
salts.

1. Release artifacts (`egregore-<target>-<version>`) are built by CI and
   signed with the project release Ed25519 key.
2. The hub operator uploads the artifact + signature (web UI or REST),
   or points the hub at an artifact directory.
3. `deploy` (web button / REST call / equivalent of wraith's
   `.update`): hub verifies the signature itself, then offers the
   update to leaves over the `update` SSH subsystem, respecting
   `update-hub` bot flag and version comparison (buildts semantics).
4. Each leaf verifies the **same detached signature** against its pinned
   release key, writes the new binary to a temp path, `fsync`s, atomically
   renames over its own executable, and re-execs (state handoff: leaves
   re-derive everything from the hub on reconnect; hubs keep their
   encrypted state file and pass no secrets through argv/env).
5. Rollback: previous binary is retained per node; `egregore rollback`
   or hub-side command reverts.
6. Failure of any step leaves the running version untouched; partial
   fleets are visible in the web UI's version matrix.

## 12. Observability

- **tracing** spans per subsystem/link/channel with structured fields;
  output human (console) or JSON (file/journal).
- Console-flag parity: the wraith one-letter log mask system
  (`m p j k c o b r x e g u s d w v t h`, `wraith:src/log.h`) maps to
  per-user console subscriptions on the WebSocket console and to
  `RUST_LOG`-style targets for file output.
- Duplicate-message suppression ("last message repeated N times")
  retained — it keeps IRC attack noise out of logs.
- **Traffic accounting** per class (irc / botnet / console / transfer)
  split today/total with daily rollover (parity with
  `wraith:src/traffic.h` and `.traffic`).
- Metrics endpoint (Prometheus text format, served on the management
  TLS listener at `/metrics`, flag-gated): link states, queue depths,
  flood counters, role assignments, op-cookie failures, task restarts.
- Debug surfaces (web UI pages + API): timers inventory (parity
  `.timers`), connection table (`.dccstat`), DNS resolver state
  (`.dns`), botnet fake-message counters.

## 13. Error Handling and Reliability Architecture

The no-panic policy (CONTRIBUTOR.md) is architectural, not stylistic:

- Every crate defines a `thiserror` error enum; `Result` is the only
  failure currency. `unwrap/expect/panic` are CI-denied in production
  paths; clippy lint set reproduced in every crate's manifest.
- **Edge validation:** IRC lines, tandem lines, HTTP requests, config,
  and state blobs are parsed by total functions that return `Result`
  and reject early. Unknown tandem codes, oversized frames, and
  malformed masks are logged-and-dropped, never propagated.
- **Degrade, don't die:** losing one IRC server rotates the pool;
  losing the SSH uplink buffers and reconnects with backoff; a failing
  write to the state store retries and alarms but does not kill the
  process; a poisoned channel member record is evicted, not crashed on.
- **Backpressure:** bounded queues everywhere; when a consumer stalls,
  producers coalesce/drop-by-priority (mode queue > chat queue), and the
  stall is surfaced as a metric.
- Supervision and watchdogs per §7.2/§7.4; restart storms degrade
  safely.
- Fuzzing: tandem codec, IRC line parser, mask matcher, JSON config
  loader,
  and state deserializer all get `cargo-fuzz` targets in CI (untrusted
  input surfaces).

## 14. Concurrency Model

- One tokio runtime (multi-thread). Blocking work (Argon2id hashing,
  binary verification, state serialization) goes through
  `spawn_blocking`.
- Shared state on the hub: a single-writer state actor owning the
  `Store`; all reads go through `arc_swap`-published immutable
  snapshots (state documents are copy-on-write; mutations produce new
  snapshots + share deltas). This gives lock-free reads for the web
  plane and deterministic delta emission.
- Leaf: the channel engine owns per-channel state behind one task;
  IRC client and botnet uplink exchange typed events over mpsc.
- No `std::sync` primitives across await points; no shared mutable
  maps without a designated owner task.

## 15. Configuration

JSON config files, selected with `-c`, validated by a strict schema
loader: malformed config is a clean startup failure with actionable
error messages, never a crash. Config files containing key material
must be `0600`; the process refuses looser permissions.

### 15.1 Leaf (member bot) config

```json
{
  "uid": 1005,
  "username": "wraith",
  "homedir": "/home/wraith",
  "portmin": 64000,
  "portmax": 64100,
  "servers": [
    "irc.choopa.net",
    "irc.servercentral.net",
    "efnet.port80.se",
    "irc.homelien.no",
    "ircs://irc.underworld.no",
    "ircs://irc.choopa.net:9999"
  ],
  "privkey_path": "/var/lib/egregore/keys/leaf.ed25519",
  "hubs": [
    {
      "host": "host01-roubaix.aces.global",
      "port": 4488,
      "hostkey": "AAAAC3NzaC1lZDI1NTE5AAAAI..."
    }
  ],
  "bots": [
    {
      "nick": "rewound",
      "host": "+ipv6-2001-41d0-257-a00-n-b.kongfuzisays.org",
      "ircname": "Rewound McBot"
    },
    {
      "nick": "soothed",
      "host": "+ipv6-2001-41d0-257-a00-n-c.kongfuzisays.com",
      "ircname": "Smoothed McBot"
    },
    {
      "nick": "founded",
      "host": "+ipv6-2001-41d0-257-a00-n-e.haxor.news",
      "ircname": "Founded McBot"
    }
  ]
}
```

| Field | Semantics |
|---|---|
| `uid`, `username` | The identity the process must run as; startup refuses a mismatch (parity with wraith's `ERR_WRONGUID`). |
| `homedir` | Base directory for resolving relative paths. |
| `handle` | The leaf's SSH identity — the authorized_keys comment its key is mapped to. Optional; defaults to the short hostname at runtime. Bots announce themselves individually on the tandem channel (§8.1). |
| `portmin`, `portmax` | Source-port range for **outbound** IRC/SSH sockets (firewall symmetry). Leaves open no listeners, so wraith's inbound-DCC meaning is retired. |
| `privkey` *or* `privkey_path` | Exactly one required. `privkey`: inline OpenSSH-format Ed25519 **private** key as a JSON string (`\n`-escaped). `privkey_path`: path to a `0600` key file. Public-key material here is rejected at load with an explicit error. |
| `hubs[]` | Ordered failover list (§4.3). `hostkey` — the hub's pinned Ed25519 public key (base64) — is **required** per entry; no trust-on-first-use (§8.1). |
| `bots[]` | One supervised child process per entry (§7.1). `nick` must be unique. `host` = vhost bound for outbound IRC; a `+` prefix selects IPv6 (wraith convention preserved). `ircname` = per-bot IRC realname — **new field**; wraith forced its default BitchX realname (`* I'm too lame to read BitchX.doc *`) on every bot. When omitted, falls back to the runtime `realname` setting. A per-bot `servers` array overrides the shared pool for that bot. |
| `servers` | Default IRC server pool shared by every bot in the file. Entries: `[ircs://]host[:port[:password]]` — an `ircs://` prefix selects TLS (default port 6697), its absence plain IRC (default 6667); IPv6 literal hosts in brackets; optional trailing server password (wraith syntax). This collapses wraith's four lists (`servers`/`servers-ssl`/`servers6`/`servers6-ssl` + the `server-use-ssl` toggle) into one pool with per-entry TLS. Pools are shuffled on load (wraith `VAR_SHUFFLE` parity). Wraith compiled its EFnet defaults in at build time (`doc/settings.txt` → `set_default.h`); Egregore's defaults live here in the config instead. Seeds the runtime `set servers` state (§15.3). |

`egregore enroll` generates the keypair, writes this skeleton with the
key reference populated, and prints the public-key line for the hub's
`authorized_keys` (§8.1).

### 15.2 Hub config

```json
{
  "uid": 1005,
  "username": "egregore",
  "packname": "mypackname",
  "master_password": "somePassWord",
  "admin_email": "admin@example.net",
  "dccprefix": ".",
  "hubs": {
    "name": "hub1",
    "host": "host01-roubaix.aces.global",
    "port": 4488,
    "authorized_keys_path": "/etc/egregore/authorized_keys"
  },
  "web_listen": { "addr": "0.0.0.0", "port": 8443 },
  "web_tls": {
    "cert": "/etc/letsencrypt/live/hub.example.net/fullchain.crt",
    "key": "/etc/letsencrypt/live/hub.example.net/privkey.key"
  },
  "state": {
    "path": "/var/lib/egregore/state.eg",
    "master_secret_ref": "env:EGREGORE_MASTER_SECRET"
  }
}
```

| Field | Semantics |
|---|---|
| `packname` | Network/pack identity shown in version strings, banners, and net-wide views (wraith `packname` parity). |
| `master_password` *or* `master_password_hash` | Bootstrap master-admin credential — exactly one required. `master_password`: plaintext, permitted **only** in a `0600` config file (enforced at startup). `master_password_hash`: Argon2id, generated with `egregore hash-password` (recommended for defense-in-depth). |
| `admin_email` | Login identity of the master admin (e-mail login, §8.4). |
| `dccprefix` | Command prefix for the web console REPL and in-channel bot commands (default `.`; wraith `dcc_prefix` parity). |
| `hubs` | **This hub's** identity and SSH listener: `name` (its handle in the net), `host`/`port` advertised to leaves (default 4488), `authorized_keys_path` (§8.1, hot-reloaded). Hub↔hub `peers` for redundancy (§4.3) are a future extension. |
| `web_listen` | TLS management listener (default 8443). |
| `web_tls` | Certificate material for the management plane: `cert` = **fullchain** PEM (leaf + intermediates), `key` = private key PEM (`0600` enforced at startup). Optional — when omitted, a self-signed certificate is generated on first start into the state directory (same policy as the SSH host key), with a UI banner warning until replaced. Renewed files are hot-reloaded (mtime watch / SIGHUP), so ACME reissue (certbot et al.) needs no restart. |
| `state` | State store path + master-secret reference (§9.2). |

The hub's own SSH host key is generated on first start into the state
directory (`0600`, stable thereafter); its public half is what leaf
configs pin as `hostkey` — and what the config generator (§8.1)
populates automatically.

### 15.3 Config vs runtime settings

Static identity (nick, vhost, ircname, keys, listeners) lives in the
JSON config and is authoritative across restarts. Dynamic behavioral
settings — the wraith `set` surface: flood thresholds, rates, RBL
lists, aliases... — live **in the state store** and are managed at
runtime via web/API/IRC commands, preserving wraith's split between
static identity/config and dynamic net-wide settings. Per-bot `botset`
overrides persist in state and are reapplied over config defaults on
start. IRC server pools are the bridge case: the config seeds the
default pool (top-level `servers`, per-bot override), while runtime
`set`/`botset servers` changes persist in state and take precedence;
bots without a state override follow the config, picked up on restart.

- Env overrides (`EGREGORE_*`) for deployment platforms; `.env` support
  for development. `egregore -c <file> --check` validates without
  running.

## 16. Wraith → Egregore Concept Map

| Wraith concept | Egregore equivalent | Change type |
|---|---|---|
| Encrypted telnet botnet (`enclink`, ghost+case3) | SSH-2 session (russh) | **Replaced** |
| Link passwords + compile-time SALT1/SALT2 | `authorized_keys` + SSH kex | **Replaced** |
| Binary-embedded encrypted config (`pack.cfg`, `-C` editor, garble, self-MD5) | JSON config files (`-c`), `0600`, no binary mutation | **Replaced** |
| Multi-bot-in-one-binary + localhub unix socket | One-command JSON launcher (`-c leaf.json`) spawns one supervised process per bot; no shared binary, no localhub | **Replaced** |
| DCC/telnet partyline (`.chat`, relay ports) | Web console (WebSocket) over TLS; SSH `tandem` channel for bot-relayed chat | **Replaced** |
| Relay `.relay <bot>` (opens relay_port) | Console relay rides existing SSH session channels | **Replaced** |
| Salted-SHA1 user passwords | Argon2id | **Replaced** |
| secpass + MD5 challenge auth | e-mail/password login (web) + HMAC-SHA256 challenge (IRC) | **Replaced** |
| AES-256-ECB userfile | AES-256-GCM state store | **Replaced** |
| Unsigned binary push over DCC for updates | Ed25519-signed artifacts over SSH subsystem | **Replaced** |
| Anti-tamper opsec (ptrace/promisc/last/pid checks, `hijack` policies) | None — dropped with the shared-shell threat model; VM/container deployment | **Removed** |
| crontab self-install | `--install-watchdog` (systemd unit or crontab) | Parity |
| tandem wire codes, userfile share deltas, roles, op cookies, floods, take, bitch, limiter, voicebitch, CIDR, RBL, DNS resolv, netsplit handling, 005 negotiation, burst/penalty scheduler, jupenick/regain, groups, cmdpass, deflag events, notes, traffic stats, console flags | Same semantics | **Parity** (see FEATURES.md) |
| TCL stub (`.tcl`) | none | Removed (already vestigial in wraith) |
| transfer.mod DCC engine | `sync`/`update` SSH subsystems | Replaced (internal-only feature in wraith) |

## 17. Future Work (post-1.0 candidates)

- Multi-master hub state (CRDT or raft-backed) for active-active
  hub pairs.
- Second factors for the management plane (TOTP/WebAuthn) — the core
  is deliberately password-based.
- IRCv3 capabilities (server-time, chghost, extended-join, account-notify)
  as first-class signals for the channel engine.
- A plugin ABI for out-of-tree Rust extensions.
- Metrics-backed automatic role rebalancing heuristics.

## 18. References

- Wraith reference source: `artifacts/wraith` (submodule).
- Wraith feature self-description: `artifacts/wraith/FEATURES.md`.
- Feature parity detail: [FEATURES.md](FEATURES.md).
- Contribution and reliability rules: [CONTRIBUTOR.md](../CONTRIBUTOR.md).
- Deliverable/acceptance management: `openspec/`.
