# config Specification

## ADDED Requirements

### Requirement: Config loading and role inference
The system SHALL load a JSON config file via `egregore -c <path>` and SHALL infer the role from its shape: a `bots` array makes the process a leaf launcher; hub fields (`hubs.name`, `authorized_keys_path`, `web_listen`) make it a hub.

#### Scenario: leaf config with bots array
- **WHEN** the config contains a non-empty `bots` array
- **THEN** the process runs as a leaf launcher for those bots
- **AND** no hub listeners are opened

#### Scenario: ambiguous config shape
- **WHEN** the config contains neither `bots` nor hub fields
- **THEN** startup exits non-zero with a message naming the ambiguity
- **AND** the process does not crash or hang

### Requirement: Strict validation with actionable errors
The loader SHALL reject unknown fields, wrong types, and out-of-range values, reporting the JSON path of each violation.

#### Scenario: malformed config
- **WHEN** any validation rule fails
- **THEN** startup fails with a non-zero exit and a message containing the offending field path
- **AND** no panic, abort, or stack trace occurs

### Requirement: Server entry syntax
Each `servers` entry SHALL match `[ircs://]host[:port[:password]]` where `ircs://` selects TLS (default port 6697), its absence plain IRC (default 6667), IPv6 literals are bracketed, and an optional trailing password follows the port.

#### Scenario: tls entry with explicit port
- **WHEN** an entry is `ircs://irc.choopa.net:9999`
- **THEN** the resolved pool item has TLS enabled, host `irc.choopa.net`, port 9999

#### Scenario: ipv6 entry
- **WHEN** an entry is `[2001:db8::1]`
- **THEN** the resolved pool item has host `2001:db8::1`, plain transport, port 6667

### Requirement: Key material handling
Exactly one of `privkey` or `privkey_path` SHALL be present in a leaf config, and exactly one of `master_password` or `master_password_hash` in a hub config. `privkey` SHALL contain an OpenSSH-format Ed25519 private key; public-key material SHALL be rejected with an explicit error.

#### Scenario: public key in privkey field
- **WHEN** `privkey` contains a value starting with `ssh-ed25519 `
- **THEN** loading fails with an error stating that a private key is required

### Requirement: File permission enforcement
When a config file contains key material or a plaintext `master_password`, the loader SHALL verify file mode `0600` (and service ownership) and refuse startup otherwise.

#### Scenario: world-readable config with inline key
- **WHEN** the leaf config mode is 0644 and contains `privkey`
- **THEN** startup refuses with a message stating the required mode

### Requirement: Identity enforcement
The process SHALL refuse to run as root, and SHALL refuse to run when `uid`/`username` do not match the effective identity (wraith `ERR_WRONGUID` parity).

### Requirement: Leaf launcher supervision
The launcher SHALL spawn one child process per `bots[]` entry, require unique `nick`s, restart failed children with bounded exponential backoff, forward SIGTERM/SIGINT, and stop children gracefully.

#### Scenario: child crash containment
- **WHEN** one bot child process exits non-zero
- **THEN** only that child is restarted after backoff
- **AND** sibling bots and the launcher keep running

### Requirement: Supporting CLI
`egregore -c <file> --check` SHALL validate the config and exit non-zero on any error without starting the bot. `egregore hash-password` SHALL read a password from stdin and print an Argon2id PHC hash; the password SHALL NOT appear in argv, logs, or error messages.

### Requirement: Launcher resilience
Config parsing and validation SHALL be total functions returning `Result`; no code path in the config loader may panic on any input (verified by a fuzz target).

