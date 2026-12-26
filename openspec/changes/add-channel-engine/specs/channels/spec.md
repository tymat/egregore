# channels Specification

## ADDED Requirements

### Requirement: Channel settings model
Channels SHALL carry the wraith flag set (enforcebans, dynamicbans, userbans, closed, bitch, botbitch, take, protect, backup, secret, rbl, cycle, inactive, voice, voicebitch, nodesynch, fastop, private, autoop, floodban, dynamic/user exempts and invites) and setting set (chanmode, topic, limit, fish-key, ban-type 0-29, caps/color limits, closed-*, voice-*, deflag policies, knock, flood-exempt, flood-lock-time, auto-delay, homechan-user, protect-backup, the flood family as N:T pairs) with wraith defaults and validation bounds. The `default` pseudo-channel SHALL seed new channels; `chanset *` applies fleet-wide (owner-only).

### Requirement: Mode enforcement
The engine SHALL enforce: deop of `+d` users, bitch/botbitch sweeps with randomized methods, ban enforcement kicks, sticky-mask re-add, protected modes/key/limit/topic restoration, server-mode bounce, and desync/fake-op kicks.

#### Scenario: user opped on bitch channel
- **WHEN** a non-`+o` user receives ops on a `+bitch` channel
- **THEN** the engine reverses it using one of the randomized methods (deop victim, kick victim, kick opper, deop opper)

### Requirement: Mask management
Global and per-channel ban/exempt/invite masks SHALL support expiry (`%XdXhXm`), sticky enforcement, reasons (<=307 chars), creator provenance, activation display, and server-set inventory. Exempts SHALL be retained while they still match an active ban. A 60-second sweep SHALL expire masks per their timers.

### Requirement: Flood protection
The engine SHALL detect per-user floods (pub, notice, ctcp, bytes, join, nick, kick, deop), mass channel floods (mpub, mbytes, mctcp, mjoin) triggering `+mi` lockdown for `flood-lock-time`, private floods to the bot with auto-ignore, and caps/color offenses - with escalating punishments per type and exemptions (`+x` users, ops/voices per `flood-exempt`, bots, masters for deop/kick classes).

#### Scenario: mass join flood
- **WHEN** joins exceed `flood-mjoin` within its window
- **THEN** the channel enters +mi lockdown for flood-lock-time, then unlocks

### Requirement: Auto-limiter
The engine SHALL maintain `limit = members - split + limit-raise` with a hysteresis band to avoid flapping, raising on floods and get-in assistance.

### Requirement: Voice and autoop policy
Voice-role behavior SHALL follow `+voice`/`-voice`, voicebitch, voice-moderate, voice-non-ident, and EVOICE punishment state; `+autoop` SHALL op users with op access.

### Requirement: Netsplit handling
The engine SHALL detect splits from quit patterns, retain split members for `wait-split`, purge thereafter, cycle when bot ops are split-stranded, and coordinate ops preferring same-server bots.

### Requirement: Closed and take enforcement
`+closed` SHALL restrict joins to channel-op-access users with ban/invite/private enforcement per settings. `+take` SHALL mass-op the botnet, mass-deop the channel with shuffled interleaved mode lines, then enforce closed+bitch.

### Requirement: RBL and client resolution
On `+rbl` channels, joiners SHALL be checked against `rbl-servers` (reverse-IP walk) with timed bans and kicks on hits; `+r` role bots SHALL resolve client hostnames (WHOX numeric IPs short-circuiting DNS).

### Requirement: Fleet channel operations
`+chan`/`-chan` SHALL propagate net-wide with added-by/ts bookkeeping; slowjoin/slowpart SHALL stagger per-bot with +/-25% jitter (>=10s spacing); cycle/down SHALL coordinate fleet-wide.

### Requirement: Hostile-event resilience
All enforcement paths SHALL be per-event isolated: any hostile MODE/ JOIN/KICK/NUMERIC sequence results in correct responses or logged drops - never a panic or stuck channel state (hostile fixture regression tests required).

