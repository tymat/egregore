# Egregore: the IRC bot network, rebuilt on 2020s assumptions

*December 26, 2026*

If you ran channel bots in the late 90s or 2000s, you know the lineage:
Eggdrop, then its harder descendants. Wraith was that lineage at its
peak — a formidable channel-war machine with a protocol-aware
scheduler, takeover detection, netsplit reasoning, and a partyline
culture that predated every team chat you use today. We ran it for
years.

But a bot built for the shared-shell era carries its era's
assumptions, and ours had aged badly in four specific places. So we
rebuilt it. Egregore is a from-scratch, Rust successor that keeps
everything wraith knew about *IRC* and replaces everything about how a
botnet is built, secured, and operated.

## Why modernize

**The threat model moved.** Wraith's botnet transport was a
hand-rolled encrypted telnet with per-line key rotation keyed to
compile-time salts baked into the binary — a design that made sense
when bots lived on other people's shells and you couldn't trust the
pipe. Today that's solving yesterday's problem with yesterday's tools.
Standard SSH-2 with Ed25519-only keys, pinned host keys, and
outbound-only connections from leaves is more secure, auditable, and
zero crypto of our own on the wire.

**Configuration moved out of the binary.** Wraith stored its encrypted
userfile *inside the running binary*, rewritten by a build/config
toolchain. Every deploy was a special event. Egregore is plain JSON
configs (`egregore -c hub.json`), mode 0600, secrets never in binaries,
validated at load with clear errors.

**The partyline became a web page.** Telnet and DCC chat were the
management plane; modern reality is a TLS web console with real
sessions, role-based access, an audit log, and a REST API — plus a
live console that preserves the partyline's soul (one-letter console
classes and all).

**Cryptography aged.** Salted SHA-1 and AES-ECB became Argon2id and
AES-256-GCM; HMAC-SHA256 op-cookies replaced ad-hoc anti-hijack
plumbing.

What we deliberately did *not* change: IRC. The channel-management
arsenal — the actual reason these bots exist — carries over in full,
and the deployment target is real networks (validated live against
Ergo; charybdis-family quirks covered in tests).

## What's in the box

- **Hub-and-leaf architecture.** A hub owns encrypted state, speaks
  SSH, serves the web plane, and never touches IRC. Leaves are
  outbound-only IRC drones, one supervised process per bot. Kill a
  leaf with `kill -9` mid-sync and it converges on restart; take the
  hub down and the leaves keep guarding channels on their last-synced
  policy — the management plane pauses, the IRC plane doesn't.
- **The full channel engine.** Bitch/botbitch, `+take` sequences with
  shuffled mass-deop, op-cookie verification against hijacks,
  manual-op/mass-op takeover detection with fleet-wide re-op
  coordination, twelve classes of flood punishment, auto-limiter with
  netsplit retention, enforcebans, sticky bans, RBL lookups, KNOCK
  invites, netfight escalation.
- **An IRC client that respects the protocol.** Full 005 negotiation,
  penalty-aware priority queues (mode traffic outranks chat — always),
  connect-burst handling, WHOX-driven membership, MONITOR/ISON nick
  regain with BX-style rotation, DEAF/CALLERID self-management, and
  CTCP cloaking so your bot answers VERSION as a persona, not a
  target.
- **Hub-authoritative state.** Users, channels, masks, and settings
  live in one encrypted document with a single-writer actor, atomic
  persistence with generation rotation, and full sync plus journalled
  deltas streamed to leaves over the existing SSH session.
- **Signed fleet updates.** The hub distributes Ed25519-signed
  binaries; leaves verify before anything touches disk, install
  atomically, re-exec, and can self-rollback. Tampered artifacts die
  at the hub with a SECURITY log line.
- **Operations tooling.** Prometheus metrics, per-class traffic
  accounting, timer/connection/DNS debug surfaces, a partyline-grade
  web console, enrollment you can run against a live hub, and
  graceful shutdown that parts no channels.
- **IPv6 as a first-class citizen.** Per-bot vhosts with the classic
  `+`-means-v6 convention, family-forcing server schemes
  (`irc6://irc.efnet.org`) for dual-stack names, and v6-ready
  listeners end to end.
- **Rust reliability discipline.** No panics anywhere in production
  code — enforced as a compile error across the workspace. All input
  is hostile; parsers are total functions; restart storms degrade
  controlled instead of crashing.

## What's next

Two things the community asks for most, both now on the roadmap:

**Scripting support.** The Eggdrop TCL ecosystem was the original
extensibility story, and nothing has truly replaced it. The plan is a
sandboxed, capability-scoped scripting layer for channel automation —
reaction rules, custom enforcement, glue — designed so a bad script
can slow your bot down but never take the fleet or the host with it.
The exact runtime is still a design decision (TCL compatibility versus
a modern embedded language versus WASM modules), and we'd rather get
the isolation model right first.

**Protocol bridging — Slack, Discord, Matrix, Telegram.** The
hub/leaf split is what makes this plausible: policy, state, and the
enforcement engine live above the transport, so bridges become a new
kind of leaf — protocol adapters that map identities and relay
messages while one policy engine governs every side. One channel
definition, consistent bans, one audit trail, four networks. The hard
part is honest identity mapping (who is really speaking, and what do
channel modes mean where the foreign protocol has no modes), and
that's where the design work will go.

## Try it

The full feature contract against the wraith reference, architecture
docs, and a getting-started guide (Docker and native) live in the
repository. If you still run channels on IRC — or want one policy
brain across the modern networks too — pull up a container and enroll
your first leaf against the running hub. The hub doesn't even need to
restart.

---

*Egregore is BSD-3-Clause. Thanks to the wraith and Eggdrop authors —
twenty years of channel-war wisdom is a serious inheritance.*
