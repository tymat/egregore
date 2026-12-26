# irc Specification

## ADDED Requirements

### Requirement: Server pool with rotation
The client SHALL rotate through its pool (config-seeded, runtime `set`/`botset servers` overrides taking precedence) with shuffle-on-load, `server-cycle-wait` backoff between attempts, and jump-to-specific-server on demand.

### Requirement: Capability negotiation
On connect the client SHALL negotiate `004`/`005` tokens (MODES, NICKLEN, MONITOR, NETWORK, PENALTY, WHOX, DEAF, CALLERID, EXCEPTS, INVEX, CPRIVMSG/CNOTICE, MAXBANS/MAXLIST, CASEMAPPING) and SHALL reset all negotiated features on disconnect.

#### Scenario: casemapping switch
- **WHEN** the server advertises a non-rfc1459 CASEMAPPING
- **THEN** nick and channel comparisons use ASCII case rules until disconnect

### Requirement: Flood-safe output scheduling
Outbound traffic SHALL pass through five priority queues (mode, server, help, play, cache) with a 200ms dequeue tick, burst accounting with decay, ircd penalty calculation per command type, stackable-command fast-dequeue, and duplicate suppression - such that the bot never exceeds its burst/rate budget on any supported ircd.

### Requirement: Connect burst discipline
On burst-aware ircds (hybrid/ratbox/charybdis/ircd-seven) the client SHALL use an elevated rate for an 18-second window, classifying grace-ending commands and demoting them rather than violating the burst.

### Requirement: Nick management
The client SHALL hold `jupenick`, rotate on collision (altchars, NICKLEN-aware), handle 432/433/437 with jupe-state tracking, and regain via ISON or MONITOR with a 2-second debounce; release commands (including botnet `rn`) SHALL free held nicks.

#### Scenario: nick collision at connect
- **WHEN** both primary and jupe nicks are taken at registration
- **THEN** the client rotates per policy and later regains the primary when MONITOR reports it free

### Requirement: Server health
The client SHALL enforce a 15-second connect timeout, detect stoned servers via a 500-second pong deadline and jump, and handle 451/465/ ERROR by rotating per policy.

### Requirement: Member enumeration
The client SHALL enumerate channel members on join and on demand using WHOX (capturing user@host and numeric IPs), chaining WHO requests to avoid SendQ overflow.

### Requirement: Untrusted input posture
Every inbound line SHALL be length-capped and validated; malformed or poison lines SHALL be dropped with a logged warning without affecting any other line or the connection - verified by fuzz and hostile fixture tests (never a panic).

