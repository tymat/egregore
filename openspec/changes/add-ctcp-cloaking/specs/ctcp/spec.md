# ctcp Specification

## ADDED Requirements

### Requirement: Persona system
Each leaf SHALL adopt one cloaking persona at start - chosen randomly unless the `cloak-script` setting pins one - with coherent fake client identity (version strings, userinfo, away messages, kick/ban reason prefixes) and rotating fake OS/environment data. Persona data SHALL be data-driven so the default corpus can be refreshed without code changes.

#### Scenario: persona coherence
- **WHEN** a leaf answers VERSION and later USERINFO and FINGER in the same session
- **THEN** all replies are consistent with the single adopted persona

### Requirement: CTCP reply table
The leaf SHALL answer CLIENTINFO (capability listing), FINGER (fabricated cloak-aware idle), USERINFO, VERSION, PING (echo only for <=80-char payloads), TIME, and ECHO/ERRMSG in the persona's voice, and SHALL give denial-consistent answers for OP/OPS/INVITE/UNBAN/WHOAMI.

### Requirement: Anti-dronemon prioritization
The first two VERSION/CLIENTINFO replies per interval SHALL be fast-queued at server priority (wraith first_ctcp_check parity).

### Requirement: Auto-away cloaking
Leaves SHALL set and clear AWAY at random intervals with persona-consistent messages (`irc-autoaway`); console sessions SHALL auto-away after `dcc-autoaway` idle.

### Requirement: Persona prefixes for enforcement actions
Kick and ban reasons emitted by the channel engine SHALL use the persona's configured prefixes (wraith kickprefix/bankickprefix parity), keeping enforcement output in-character.

### Requirement: No identity leakage
No CTCP reply SHALL reveal the bot's real version, real OS/uname, actual uptime, or any internal state. Verified by tests that inspect all reply paths against the known real values.

#### Scenario: version probe
- **WHEN** any client sends CTCP VERSION
- **THEN** the reply matches the persona corpus and contains no Egregore identifiers

### Requirement: CTCP CHAT dropped
CTCP CHAT SHALL receive no special handling; no listening port SHALL ever open in response to any CTCP.

### Requirement: CTCP resilience
Malformed or oversized CTCPs SHALL be dropped per-line with a logged warning; CTCP floods SHALL be punished through the `flood-ctcp` path; reply volume SHALL remain within the output scheduler's budget.

