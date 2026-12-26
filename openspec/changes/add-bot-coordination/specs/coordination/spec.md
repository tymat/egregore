# coordination Specification

## ADDED Requirements

### Requirement: Role assignment
Opped, linked bots SHALL divide channel labor across the wraith role table (voice, flood, op, deop, kick, ban, topic, limit, resolv, revenge, chanmode, protect, invite - each with target count) via round-robin assignment preserving incumbents where possible, rebalancing every 10 seconds and on membership/op events.

### Requirement: Op cookies
Bot-to-bot ops SHALL be authenticated by cookies: HMAC-SHA256 over timestamp + randomness + a per-bot monotonic counter, with per-nick hash characters, carried as `MODE #chan +o<nick>... -b <cookie>`. Validation SHALL enforce a 3900-second slack, per-opper replay counters (cleared on link), and per-nick hash checks.

#### Scenario: replayed cookie
- **WHEN** a cookie with an already-seen counter is observed
- **THEN** validation fails with the counter failure mode, the event feeds deflag, and a hijack alarm is raised if self-opped

#### Scenario: forged cookie
- **WHEN** the hash characters do not match the opped nick
- **THEN** the opped client is probabilistically kicked, the opper kicked 1-in-7, and a deflag event is recorded

### Requirement: Op request verification
`gi o` requests SHALL include a random non-split channel member's nick+userhost; responders SHALL verify it against their own view, the network identity, and member counts before opping, with <=2-hop preference, `op-requests` rate limiting, `op-bots` caps, and lag suppression.

### Requirement: Get-in assistance
`gi i` SHALL coordinate re-entry to locked channels: probabilistic responder election (`in-bots`), limit raising, removal of bans matching the requester, and key relay (`gi K`).

### Requirement: Mass-mode coordination
`mr` SHALL distribute computed mode-line shares across opped bots (bots/alines/slines/overlap parameters) with interleaved ordering.

### Requirement: Takeover defense
The net SHALL detect mass deop/mass op (>=3 events by non-bots) and manual ops, responding per deflag policies with protect-role kicks, revenge actions, and `fight-threshold` escalation (`do_protect`: auto-set bitch/botbitch/+backup). Strict channels SHALL apply their manual-op rules to everyone with no exemptions, including owners.

### Requirement: Killed-bot escalation
The hub SHALL count killed bots; at `kill-threshold` it SHALL set `+closed +bitch +backup` fleet-wide (`kl`).

### Requirement: Coordination resilience
Coordination messaging loss or disagreement SHALL degrade the affected channel to single-bot behavior with a logged warning - never a panic or contradictory mode loops.

