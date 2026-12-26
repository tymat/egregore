# botnet-transport Specification

## ADDED Requirements

### Requirement: Hub SSH server
The hub SHALL accept leaf connections over SSH-2 on a configurable port (default 4488), using an Ed25519 host key generated on first start into the state directory with mode `0600` and stable across restarts.

#### Scenario: first start generates host key
- **WHEN** the hub starts and no host key exists in the state directory
- **THEN** an Ed25519 host key is created with mode 0600
- **AND** subsequent starts reuse the same key

### Requirement: Restricted SSH policy
Both endpoints SHALL negotiate only curve25519-sha256 key exchange, aes256-gcm@openssh.com or chacha20-poly1305 ciphers, and Ed25519 identities, and SHALL reject password authentication, pty, X11, agent, and port-forwarding requests.

#### Scenario: forwarding request refused
- **WHEN** a client requests direct-tcpip forwarding
- **THEN** the request is denied and the event is logged

### Requirement: Leaf outbound-only operation
A leaf SHALL initiate outbound SSH connections to its configured, ordered hub list and SHALL NOT open any listening socket at any time.

#### Scenario: no listeners
- **WHEN** a leaf is running
- **THEN** a socket scan of the host shows zero listening ports owned by the leaf process

### Requirement: Host-key pinning
The leaf SHALL verify the hub's presented host key against the pinned `hostkey` from its config. Unknown or changed host keys SHALL be refused with a loud log entry containing the fingerprint; no trust-on-first-use SHALL occur.

#### Scenario: changed hub host key
- **WHEN** the hub presents a key different from the pinned `hostkey`
- **THEN** the connection attempt aborts before authentication
- **AND** an error naming both fingerprints is logged

### Requirement: Hub failover
On connection loss, the leaf SHALL walk its ordered hub list with exponential backoff and jitter, returning to the primary when reachable.

### Requirement: authorized_keys enrollment
The hub SHALL load `authorized_keys_path` (OpenSSH format, Ed25519 only) mapping each key to the bot handle in its comment, SHALL hot-reload on file change and on each new connection, and SHALL reject keys that are unknown or whose handle has no bot user record, logging the key fingerprint.

#### Scenario: appended key takes effect without restart
- **WHEN** a new leaf public key is appended to authorized_keys while the hub runs
- **THEN** that leaf's next connection authenticates successfully without a hub restart

#### Scenario: one session per handle
- **WHEN** a second leaf connects with a handle that already has a live session
- **THEN** the older session is displaced and the event is logged with a reason

### Requirement: Channel multiplexing
A single SSH session SHALL carry the `tandem` control channel and the `egregore-sync@egregore` and `egregore-update@egregore` subsystems - one TCP port for control, state sync, and updates.

### Requirement: Enrollment tooling
`egregore enroll` SHALL generate an Ed25519 keypair (0600), emit a leaf config skeleton, and print the authorized_keys line. `egregore gen-leaf-config` SHALL emit complete leaf configs with the hub's public host key, host, and port populated, one keypair per `--nick`, and with `--authorize` SHALL append the public keys to authorized_keys with handle comments.

#### Scenario: generated config connects
- **WHEN** a config emitted by gen-leaf-config (with --authorize) is used to start a leaf
- **THEN** the leaf authenticates and links without any manual key copying

### Requirement: Transport resilience
Transport-level failures (handshake errors, resets, timeouts) SHALL result in logged reconnect attempts under the supervision policy and SHALL never panic or terminate the process.

