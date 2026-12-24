# Tasks: add-ssh-botnet-transport

- [x] Hub: russh server, host key auto-generated on first start into state dir (0600, stable across restarts), listener default port 4488
- [x] Enforce SSH policy both directions: curve25519-sha256 KEX only, aes256-gcm/chacha20-poly1305 only, Ed25519 keys only, publickey auth only
- [x] Reject pty, X11, agent, and tcp/ip forwarding requests explicitly (channel_failure + audit event)
- [x] Leaf: outbound-only client; ordered hub list with exponential backoff + jitter; the leaf code path contains no bind() (design guarantee; integration tests connect outbound only)
- [x] Host-key pinning: compare presented key against config `hostkey`; unknown or changed key → refuse connection, log fingerprint loudly (regression test for changed-key case: `changed_host_key_is_refused_with_fingerprints`)
- [x] authorized_keys loader: OpenSSH format, Ed25519 only, key comment must equal bot handle; hot-reload on file mtime change and on each new connection
- [x] Key→handle→user-record mapping; reject unknown/mismatched keys with fingerprint in the audit log; enforce one live session per handle (displace oldest with logged reason; generation-guarded retirement)
- [x] Channel multiplexing: `tandem` session channel + `egregore-sync@egregore` + `egregore-update@egregore` subsystems on the single SSH connection
- [x] Keepalives: SSH-level every 30s (both ends, keepalive_max 3); tandem `pi`/`po` with RTT tracking deferred to `add-tandem-protocol` (where the tandem channel becomes meaningful) — delivered there: Rtt events feed the web netview + rtt_ms metrics (live-verified on the rig: `bot \`botA\` RTT 1ms`)
- [x] `egregore enroll`: generate Ed25519 keypair (0600), emit leaf config skeleton, print authorized_keys line
- [x] `egregore gen-leaf-config --handle H --nick a --nick b [--authorize]`: reads the hub's own public host key, emits a complete leaf config with `hostkey`/`host`/`port` populated, `--authorize` appends the pubkey to authorized_keys with the handle comment (verified live end-to-end)
- [x] Fuzz/integration: garbage handshakes and truncated banners must never kill the hub listener (test: `garbage_on_the_listener_never_kills_the_server`)
- [x] Verify supervise/restart policy: transport task failure triggers backoff reconnect, not process exit (run_transport loop + FailoverBackoff tests)

## Notes

- **Identity amendment** (docs/ARCHITECTURE.md §8.1 updated): the SSH
  session authenticates the **leaf** (one keypair per leaf config,
  authorized_keys comment = leaf handle; `handle` field added to the
  leaf schema, defaulting to the short hostname). Individual bots
  declare themselves on the tandem channel in the next change
  (`add-tandem-protocol`) — the earlier "one keypair per bot" wording
  conflicted with the single-`privkey` schema and was corrected.
- Verified live: hub + leaf processes link, all three subsystems open,
  displacement works, SIGTERM → graceful shutdown of hub, launcher,
  and bot child.
- 20 tests in `egregore-ssh` (13 unit + 7 integration), workspace gate
  (fmt + clippy deny-set + 53 tests) fully green.
