# Proposal: add-ssh-botnet-transport

## Why

The botnet's security posture rests on replacing wraith's encrypted
telnet (`enclink`) with standard SSH-2 and public-key enrollment
(docs/FEATURES.md §2–§3, docs/ARCHITECTURE.md §8.1).

## What Changes

- Capability `botnet-transport` is ADDED: hub SSH server, leaf outbound
  client with hub failover, host-key pinning, `authorized_keys`
  enrollment, channel multiplexing, and the enrollment/generator CLI.

Parity impact (FEATURES.md): §2 linking/topology semantics — parity;
transport mechanics modernized (§3). §15 rows for enclink/telnet.

Security impact (ARCHITECTURE.md §10): SSH-2 with restricted
algorithms, Ed25519-only identities, no password auth, no
pty/X11/agent/port forwarding; leaves listen on nothing; no
trust-on-first-use.

Reliability impact: connection loss triggers ordered failover with
backoff and jitter; transport errors degrade to reconnect, never crash.

Depends on: add-config-schema.

## Impact

- Specs: `botnet-transport/spec.md` (ADDED)
- Code: `crates/egregore-ssh`, `crates/egregore-botnet` (link layer)
