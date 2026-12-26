# Tasks: add-users-and-flags

- [x] UserRecord: e-mail (unique, case-normalized, indexed), handle (<=30, canonical, renameable), registered nicks list, bot flag, global flags bitmask, hostmasks, Argon2id password, cmdpass hashes, entries (comment/info/laston/added/modified/SET/stats)
- [x] Flag letters and implication rules: a->n->m->o, i->j; grant-time sanity checks reject illegal flag combinations (parity with wraith flags.cc sanity_check - egregore rejects with an explanation where wraith silently stripped)
- [x] Bot flags c/B/u/r/l/y/f; hub levels (999 = leaf); bot records with address/uplink/groups
- [x] Per-channel user flags (d k o q v x w + O m n per-channel); `+private` channel isolation from non-channel-ops
- [x] Hostmask matching: wildmatch + CIDR (same-family validation), best-match scoring, comma->`?` normalization - unit tests from wraith's known cases + fuzz target (`fuzz/mask_match.rs`)
- [x] Notes: user@bot routing, sock:nick targeting, 450-char cap, via-chan addressing, expiry/listing (model + ops; wire routing lands with add-bot-coordination)
- [x] Deflag automation: events (bad-cookie, manop, mdop, mop, revenge triggers) applying channel policies ignore/deop/kick/delete/react
- [x] `su` identity switch: non-owners must supply the target password; no nested su
- [x] Groups membership + `%group` filtering support
- [x] Permanent master admin: bootstrapped from hub config, cannot be deleted or de-flagged below owner (PERMANENT marker bit, not on the wire; enforced in del_user/chflags)
- [x] Higher-level invisibility: lower-privileged users cannot view or act on records of higher level (whois restriction parity)
- [x] Regression tests for every implication and rejection rule
- [x] Wiring: link-peer gate refuses bots without a `+o` bot record (`gen-leaf-config --authorize` provisions them; live-verified refusal + acceptance)

