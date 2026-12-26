# botnet-protocol Specification

## ADDED Requirements

### Requirement: Line framing
The tandem/2 protocol SHALL be UTF-8 text, one command per newline-terminated line, with integers encoded in decimal. Lines longer than 8 KiB SHALL be dropped and logged (rate-limited); they SHALL NOT disconnect the link or crash the process.

#### Scenario: oversized line
- **WHEN** a 9 KiB line arrives on the tandem channel
- **THEN** the line is dropped, a warning is logged, and the session remains usable

### Requirement: Command table
The dispatcher SHALL implement the wraith-parity command set: `v tb n u un el pi po ts l ul r t td c a pt j nc aw i p ct w cp lo e bye rc rr va vab s sb si gi mr rn kl cjoin cpart cset cycle down sj sp`. Unknown command codes SHALL be logged and ignored.

### Requirement: Version handshake
Before any state or console traffic flows, peers SHALL exchange the `v` handshake (build timestamp, commit, feature flags, role) and `tb` identity assertion. Mismatched or malformed identities SHALL terminate the link with a logged reason.

### Requirement: Anti-spoof routing
Every routed message SHALL be validated so that the link it arrived on equals the expected next hop for the claimed origin. Violations SHALL be dropped with rate-limited fake-message alerts (at most one per 10 seconds per link).

#### Scenario: spoofed origin
- **WHEN** a message claiming origin `botA` arrives on the link to `botB`
- **THEN** the message is dropped and a fake-alert is logged once per rate window

### Requirement: Keepalive and link health
Links SHALL exchange `pi`/`po` with per-link RTT tracking. Dead links SHALL be pruned with a broadcast announcing subtree loss counts.

### Requirement: Time synchronization
Hubs SHALL broadcast `ts` timesync; log timestamps on the hub SHALL be normalized against it.

### Requirement: Remote command execution
`rc`/`rr` SHALL execute allow-listed commands on a target bot only when both the originating bot identity (SSH-verified) and the impersonated user's flags authorize the command on the executing bot. Dangerous commands (die, restart, suicide, fleet-wide mass operations) SHALL require explicit configuration opt-in.

#### Scenario: unauthorized remote command
- **WHEN** a leaf receives `rc` for a command not on the allow-list
- **THEN** the command is refused, the attempt is logged, and an audit event is recorded

### Requirement: Console and note relay
Console traffic (`c`/`a`/`pt`/`j`/`nc`/`aw`/`i`) and notes (`p`, `user@bot` routing, 450-character cap) SHALL propagate across the net through hub routing.

### Requirement: Codec robustness
The tandem codec SHALL be a total function over arbitrary bytes: parsing failures produce per-line errors (drop + log), never panics - verified by a fuzz target in CI.

