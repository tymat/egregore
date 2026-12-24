# Contributing to Egregore

Thank you for your interest in contributing! Egregore is a modern IRC bot
network written in Rust, and we hold it to a high bar because it runs
unattended for months at a time, guarding channels around the clock.

## The Prime Directive: No Panics

**The single most important rule of this codebase: the bot must never panic.**

Egregore bots run unattended on remote shells and servers. A panic means a
bot goes down, channels lose their protection mid-attack, and someone gets
paged at 4 AM. Worse, everything the bot processes is **untrusted input**:
IRC traffic, botnet traffic, and user files are all attacker-controlled to
some degree. A malformed message from a random IRC user must never be able
to take a bot — let alone a hub — down.

Panics are therefore treated as correctness bugs, not as an error-handling
strategy.

### Hard rules

- `panic!`, `todo!()`, `unimplemented!()`, and `unreachable!()` are
  **forbidden** in production code paths (they are fine in tests).
- `unwrap()` and `expect()` are **forbidden** in production code paths.
  If a value can be `None`/`Err` — even "impossibly" — handle it. Reserve
  `expect()` for test code, and even there prefer proper assertions.
- `assert!` / `assert_eq!` are test-only. In production code, return an
  error or log and degrade instead.
- Avoid panic-capable operations on data whose length or shape you do not
  control:
  - Slicing (`v[i]`, `v[a..b]`, `s.split(...).next().unwrap()` patterns).
    Use `get()`, `get_mut()`, and checked parsing instead.
  - Integer overflow. In debug builds arithmetic panics; in release it
    wraps. Either way it is wrong on untrusted input — use
    `checked_*`, `saturating_*`, or `wrapping_*` deliberately, and
    validate ranges (nick lengths, counters, timestamps, line lengths)
    before doing math on them.
- `unsafe` code requires a comment justifying why it is sound and why a
  safe alternative cannot be used. Most PRs should contain none.

### What to do instead

- Model failure explicitly: functions return `Result` with a typed error
  (`thiserror`-style enums per crate/module). Do not `Box` errors into
  string soup at module boundaries.
- At system edges (IRC message parsing, botnet frame decoding, config and
  userfile loading, web request handling), validate and **reject early**
  with a logged warning. Malformed input is dropped, never propagated
  inward.
- Errors that cannot be handled locally bubble to the owning subsystem,
  which logs with context and **degrades gracefully**: skip the message,
  close that one connection, retry with backoff. The process keeps
  running.
- A supervisor task watches each subsystem; a crashed task is restarted
  and the incident is logged loudly. But treat any such restart as a bug
  to be fixed, not a safety net to be relied on.

### Enforcement

CI runs `cargo clippy` with the following lints as **errors** on all
production code (tests are exempt via `#![cfg_attr(test, allow(...))]`):

```toml
[lints.clippy]
panic = "deny"
unwrap_used = "deny"
expect_used = "deny"
todo = "deny"
unimplemented = "deny"
unreachable = "deny"
indexing_slicing = "deny"
arithmetic_side_effects = "deny"
integer_division = "warn"
string_slice = "warn"
```

If a lint must be lifted in a specific spot, `#[allow(...)]` requires an
inline comment explaining why the code is nevertheless panic-free.

## Code Style

- Format with `cargo fmt` (rustfmt defaults). CI checks it.
- Follow the existing crate layout and naming conventions; write code
  that reads like its neighbors.
- Prefer the standard library and the crate dependencies already in use;
  adding a dependency deserves a sentence of justification in the PR.
- Public items get doc comments; non-obvious logic gets a comment saying
  *why*, not *what*.

## Development Workflow

1. Fork the repository and create a feature branch.
2. Make your change with tests. Bug fixes need a regression test that
   fails before the fix; new features need unit tests and, where
   practical, an integration test against the mock IRC/botnet test
   harness.
3. Ensure the following all pass locally:

   ```sh
   cargo fmt --check
   cargo clippy --all-targets -- -D warnings
   cargo test
   ```

4. Open a pull request with a clear description of *what* and *why*.

## Commit Messages

Use [Conventional Commits](https://www.conventionalcommits.org/)
(`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, ...). Keep the
subject line imperative and under ~72 characters.

## Reporting Bugs

Open an issue with: what you did, what you expected, what happened, bot
and hub versions, and relevant log excerpts (redact hostmasks/passwords
you care about). If the bot misbehaved on specific IRC input, include the
raw line if you have it — it is usually the fastest path to a fix.

## License

By contributing to Egregore, you agree that your contributions will be
licensed under the [BSD 3-Clause License](LICENSE.md).
