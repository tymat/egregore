# Questions, Suggestions, and Design Decisions

After reading through both the Eggdrop and Wraith codebases in depth, here are my questions and suggestions for the Egregore project. Please reply inline below each question — I'll pick up your answers when you let me know it's ready.

---

## Architecture Questions

### Q1: Hub/Leaf topology — how strict?

Wraith enforces a strict separation: hubs never connect to IRC, leafs store nothing locally. In a NATS-based architecture, the hub/leaf distinction becomes more about roles than network topology (any node can publish/subscribe).

**Do you want to preserve the strict "hubs never touch IRC" rule, or would you consider a more flexible model where any bot can optionally act as a hub?**

Answer:

---

### Q2: NATS Jetstream — embedded or external?

NATS can run as:
1. **External service**: You deploy a NATS server separately, bots connect to it
2. **Embedded**: One bot (the hub) runs an embedded NATS server, others connect to it
3. **NATS leaf nodes**: Hub runs NATS, leaf NATS instances cluster with it

Option 1 is simplest but adds infrastructure. Option 2 is closest to Wraith's model where the hub IS the coordination point. Option 3 gives resilience.

**Which model do you prefer? This shapes the entire deployment story.**

Answer:

---

### Q3: Multi-network support?

Eggdrop supports connecting to multiple IRC networks. Wraith is single-network (optimized for EFNet).

**Should Egregore support multiple IRC networks from a single botnet, or stay EFNet-focused like Wraith?**

Answer:

---

### Q4: Web management scope

The introduction says "JSON and WebSockets based system + REST style endpoints."

**Is this just an API (headless, meant for scripts/tools to consume), or do you also want a web UI (HTML dashboard) for managing the botnet? If UI, any preferences on the frontend stack?**

Answer:

---

## Feature Questions

### Q5: Cookie-based opping — keep or rethink?

Wraith's cookie opping uses a custom hash/encryption scheme to prevent op hijacking from network stream capture. This is a sophisticated system but complex to implement.

**Is cookie opping still relevant to your use case? Do you operate on networks where stream hijacking is a real threat, or could a simpler op verification scheme work?**

Answer:

---

### Q6: User flag system — Wraith's or custom?

Wraith has ~20 user flags (`+a`, `+n`, `+m`, `+o`, `+d`, `+k`, `+v`, `+q`, `+x`, `+p`, `+j`, `+i`, etc.) and ~7 bot flags (`+B`, `+c`, `+f`, `+l`, `+r`, `+u`, `+y`). The introduction says "We don't need to be compatible with all the eggdrop/wraith flags."

**Do you want to simplify the permission model? For example, collapse to fewer tiers (admin/owner/op/user) with per-channel overrides? Or keep the granular flag system for power users?**

Answer:

---

### Q7: FiSH encryption — include?

Both Wraith and Eggdrop support FiSH (Blowfish-based IRC channel encryption). It's legacy but still used in some communities.

**Is FiSH support needed, or should Egregore skip it in favor of modern alternatives (or no channel encryption)?**

Answer:

---

### Q8: Bot role auto-assignment

Wraith's decentralized role system (voice bot, flood bot, limit bot, resolve bot, etc.) is elegant but complex — bots negotiate roles per-channel without a coordinator. In an NATS architecture, a hub could centrally assign roles instead.

**Prefer decentralized role negotiation (like Wraith) or centralized assignment from the hub?**

Answer:

---

### Q9: IRCv3 capabilities

Eggdrop has comprehensive IRCv3 support: SASL, account-notify, extended-join, WHOX, monitor, chghost, message-tags, server-time, echo-message. Wraith has partial support (CALLERID, DEAF, MONITOR, WHOX, CPRIVMSG/CNOTICE).

**Should Egregore target full IRCv3 compliance from the start, or focus on the EFNet-relevant subset (EFNet doesn't support services/SASL)?**

Answer:

---

### Q10: Scripting/module system priority

The introduction lists scripting and modules as "future features." Eggdrop's module system (dlopen-based with dependency management) and Tcl/Python scripting are its greatest strengths.

**How important is extensibility for v1? Should we design the architecture to be plugin-friendly from the start (trait-based module interface in Rust), even if we don't ship scripting initially?**

Answer:

---

## Technical Questions

### Q11: Async runtime

Rust has two main async runtimes: **tokio** (most popular, larger) and **async-std** (lighter). For an IRC bot with WebSocket API + NATS client, tokio is the natural choice since both the NATS client crate (`async-nats`) and most WebSocket libraries use it.

**Any preference, or is tokio fine?**

Answer:

---

### Q12: IRC library choice

Options for IRC in Rust:
1. **irc** crate — most established, full-featured
2. **Custom implementation** — Wraith and Eggdrop both hand-roll IRC parsing for control over edge cases
3. **Lightweight parser only** — use something like `irc-proto` for parsing, build connection management ourselves

Given the bot needs precise control over mode handling, flood detection, and timing, I'd lean toward option 3 (parser + custom connection layer).

**Preference?**

Answer:

---

### Q13: SQLite schema design approach

For the SQLite config system replacing Wraith's binary packing, there are two approaches:
1. **Structured schema**: Dedicated tables for users, channels, bans, settings, bots — typed and queryable
2. **Key-value with namespacing**: Simpler `(scope, key, value)` table like Wraith's `set` variables — flexible but less type-safe

**Preference? I'd recommend structured schema for core data (users, channels, bots) with a KV table for extensible settings.**

Answer:

---

### Q14: Deployment target

Wraith targets Linux/FreeBSD/OpenBSD/Solaris with binary packing for distribution. Egregore drops binary packing.

**What's the deployment model? Docker containers? Standalone binaries? Systemd services? This affects how we handle configuration, logging, and process management (Wraith auto-manages crontab entries).**

Answer:

---

## Suggestions

### S1: Start with the IRC core

I'd suggest the first OpenSpec change should be a minimal IRC connection layer: connect to a server, join a channel, parse messages, handle PING/PONG. This proves out the Rust architecture and async patterns before tackling the complex botnet/protection systems.

### S2: Design the NATS message schema early

Since NATS replaces the entire botnet protocol, the message subjects and payload formats are a critical design decision. I'd suggest mapping Wraith's botnet commands (link, unlink, userfile share, remote command, trace, etc.) to NATS subjects before writing code.

### S3: Separate the web API from the bot process

Rather than embedding an HTTP/WebSocket server in every bot, consider running the management API as a separate service (or only on hubs). This keeps leaf bots lightweight and reduces attack surface.

### S4: Use Wraith's JSONRPC.md as a starting point for API design

The `artifacts/wraith/JSONRPC.md` already maps out command categories and suggests a phased approach. The command taxonomy (user management, bot network, channel ops, server, etc.) translates directly to REST/WebSocket API resource groups.

### S5: Consider the eggdrop_wraith_comparison.md task

The introduction mentions creating `docs/eggdrop_wraith_comparison.md` as a prerequisite. I can generate this document as a detailed feature-by-feature comparison if you'd like — it would be useful reference for making design decisions throughout the project. Let me know if you'd like me to create it.
