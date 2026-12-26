# Proposal: add-tandem-protocol

## Why

The botnet needs its control protocol: topology management, console relay, remote execution, and coordination messaging - carrying wraith's tandem command semantics over the SSH channel as "tandem/2" (docs/FEATURES.md section 2, docs/ARCHITECTURE.md section 8.2).

## What Changes

- Capability `botnet-protocol` is ADDED: line framing, the full command table, version handshake, anti-spoof routing, keepalive, timesync, and gated remote execution.

Parity impact (FEATURES.md): section 2 - command codes, keepalive, traceroute, timesync, groups, anti-spoofing are parity; crypto-negotiation family deleted (SSH made it redundant); `gi`/`mr`/`rn` promoted from zapf to first-class.

Security impact: routed-message origin validation; remote command execution allow-listed and RBAC-checked at both ends; dangerous commands require explicit opt-in (ARCHITECTURE.md section 10.2).

Reliability impact: oversized/malformed frames are dropped and logged; codec is fuzzed; unknown codes never crash the dispatcher.

Depends on: add-ssh-botnet-transport.

## Impact

- Specs: `botnet-protocol/spec.md` (ADDED)
- Code: `crates/egregore-botnet`, `crates/egregore-core` (codec)

