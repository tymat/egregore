# Egregore

**A modern IRC bot network, written in Rust.**

Egregore is a hub-and-leaf IRC channel management bot network — a spiritual
successor to [wraith](https://github.com/wraith/wraith) and the classic
[eggdrop](http://www.eggheads.org) lineage, rebuilt on modern transport
security, modern cryptography, and modern operations practice. It aims for
feature parity with wraith's considerable IRC/channel-management toolkit
while replacing everything about how a botnet is built, secured, and
managed.

```
                        ┌─────────────────────────────┐
                        │            HUB              │
                        │  • SSH server (bot uplink)   │
                        │  • TLS web management UI     │
                        │  • Authoritative userfile    │
                        │  • Never connects to IRC     │
                        └──────────┬──────────────────┘
                 SSH (key-auth) │  │  │
              ┌─────────────────┘  │  └────────────────┐
              │                    │                    │
        ┌─────┴─────┐        ┌─────┴─────┐        ┌─────┴─────┐
        │   LEAF    │        │   LEAF    │        │   LEAF    │
        │ IRC drone │        │ IRC drone │        │ IRC drone │
        └─────┬─────┘        └─────┬─────┘        └─────┬─────┘
              │                    │                    │
           IRC network ────────────┴────────── your channels
```

## Why Egregore?

Wraith was a leap forward for its era, but three of its core assumptions
have aged badly:

| Area | Wraith (legacy) | Egregore (modern) |
|---|---|---|
| Botnet transport | Custom AES-encrypted telnet with per-line key rotation keyed to compile-time salts baked into the binary | Standard **SSH-2** with strong key exchange and cipher negotiation |
| Bot authorization | Hand-configured bot records + shared secrets stored inside the binary | **Public SSH keys** in the hub's `authorized_keys` — adding a bot is a one-line key append |
| Configuration | Encrypted blobs rewritten *into the running binary* by a build/config toolchain | Plain **JSON files** (`egregore -c config.json`) with `0600` permissions; secrets never live in binaries |
| Management | Telnet/DCC partyline | **TLS-secured web interface** with live console, full RBAC, and a REST API |
| Passwords | Salted SHA-1 | **Argon2id** |

Nothing about IRC itself was wrong — so the entire IRC-facing feature set
(the part wraith excelled at) carries over.

## Highlights

- **Secure by default botnet**: leaf bots make *outbound-only* SSH
  connections to the hub. Leaves listen on no ports at all. Host keys are
  pinned; a new bot is authorized by appending its public key to the hub's
  `authorized_keys`.
- **Web management plane**: every partyline capability — user admin,
  channel settings, botnet topology, fleet-wide command execution, live
  log streaming, the chat console — over authenticated TLS.
- **Full channel-management arsenal** (feature parity with wraith):
  bitch/botbitch mode, `+take`, mass-deop/mass-op/manual-op takeover
  protection, hijack-proof op cookies, per-bot role assignment
  (voice/kick/ban/limit/resolv/flood...), flood protection for pub/CTCP/
  join/nick/deop/kick/byte-count/caps/color/mass floods, auto-limiter,
  auto-voice, CIDR bans, DNSBL/RBL banning, client DNS resolution,
  netsplit detection and recovery, KNOCK invites, and more.
- **Modern IRC handling**: server pools with rotation and backoff,
  full `005` negotiation (CALLERID, DEAF, MONITOR, KNOCK, CPRIVMSG/
  CNOTICE, WHOX), nick juping/regaining, connect-burst awareness,
  penalty-aware output queues, IPv6, TLS to IRC servers, optional FiSH.
- **Hub-authoritative state**: the hub owns the userfile (users, channels,
  masks, settings); leaves hold a runtime copy streamed over the existing
  SSH session — no extra ports, no extra trust.
- **One-command fleet updates**: the hub distributes signed binaries;
  leaves verify signatures and atomically self-replace.
- **Rust reliability**: no panics, anywhere, ever — see
  [CONTRIBUTOR.md](CONTRIBUTOR.md). All input is treated as untrusted.

## Documentation

| Document | Contents |
|---|---|
| [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) | **Start here** — build a hub, enroll leaves, manage channels |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Complete system architecture |
| [docs/FEATURES.md](docs/FEATURES.md) | Complete feature set (wraith parity + modernization) |
| [CONTRIBUTOR.md](CONTRIBUTOR.md) | Contribution guide and coding rules |
| [LICENSE.md](LICENSE.md) | BSD 3-Clause license |

Specifications, deliverables, and acceptance criteria are managed with
[OpenSpec](openspec/) changes under `openspec/changes/`.

## Status

**Implemented.** All 14 OpenSpec changes are complete — config schema,
SSH botnet transport, tandem protocol, encrypted state store,
users/flags, web auth + GUI, IRC client, channel engine, bot
coordination, CTCP cloaking, signed fleet updates, observability, and
reliability hardening — with unit/integration tests and live end-to-end
verification, including against a real IRCd (Ergo). The wraith
reference source remains vendored as a submodule at `artifacts/wraith`
as the authoritative feature-parity reference.

## License

Egregore is released under the [BSD 3-Clause License](LICENSE.md).
