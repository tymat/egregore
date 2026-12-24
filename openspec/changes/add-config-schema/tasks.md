# Tasks: add-config-schema

- [x] Define serde types for leaf config (uid, username, homedir, portmin/portmax, privkey|privkey_path, hubs[], bots[], servers) with deny-unknown-fields
- [x] Define serde types for hub config (packname, master_password XOR master_password_hash, admin_email, dccprefix, hubs{name,host,port,authorized_keys_path}, web_listen, web_tls, state)
- [x] Implement server-entry parser: `[ircs://]host[:port[:password]]`, bracketed IPv6, per-scheme default ports (6697 TLS / 6667 plain) — with unit tests for every valid/invalid form
- [x] Implement XOR validation (privkey vs privkey_path; master_password vs master_password_hash) with distinct error codes
- [x] Reject public-key material in `privkey`/`privkey_path` at load (regression test: ssh-ed25519 AAAA... value must fail with explicit message)
- [x] Enforce 0600 (and correct owner) on config files containing key material or plaintext master_password; refuse startup otherwise
- [x] Enforce uid/username match with euid; refuse root execution
- [x] Role inference: `bots[]` present → leaf launcher; hub fields → hub; ambiguous/unknown shape → clean error
- [x] Launcher: spawn one supervised child per `bots[]` entry (unique-nick validation), restart with bounded backoff, SIGTERM/SIGINT forwarding, graceful child stop
- [x] `egregore -c <file> --check` validates and prints a report without running
- [x] `egregore hash-password` reads a password from stdin (no argv leakage) and prints an Argon2id PHC string
- [x] Fuzz target: config loader (malformed JSON, wrong types, oversize values) must never panic — only Err with messages (deterministic random-input stress tests run on stable CI; cargo-fuzz targets scaffolded in `fuzz/`, deep runs pending nightly `cargo install cargo-fuzz`)
- [x] CI: clippy lint set from CONTRIBUTOR.md active on the config crate (workspace-level denies, verified clean)

## Notes

- `privkey_path` target-file permissions (0600) will be enforced when
  the key is actually loaded — that lands with
  `add-ssh-botnet-transport`.
- Hostkey validation is structural (base64 shape) here; real Ed25519
  parsing also lands with the transport change.
- Runtime placeholders (`run_leaf_bot`, `run_hub_placeholder`) park
  until the transport/IRC changes arrive; the launcher supervision is
  final behavior, verified end-to-end with a live SIGTERM test.
