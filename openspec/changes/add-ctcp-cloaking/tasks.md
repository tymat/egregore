# Tasks: add-ctcp-cloaking

- [ ] Persona model: script families (wraith's 11 — plain/mIRC-style/BitchX-variants/custom themes), one selected at random per leaf start unless `cloak-script` pins it; per-persona userinfo strings, kick/ban prefixes, away messages
- [ ] Rotating fake environment data per persona: fake OS/uname, fake client version strings (data-driven corpus, refreshable without code changes)
- [ ] CTCP reply table, persona-consistent: CLIENTINFO (capability list + descriptions), FINGER (cloak-aware fabricated idle), USERINFO, VERSION, PING (echo ≤80 chars), TIME, ECHO/ERRMSG; denial-consistent OP/OPS/INVITE/UNBAN/WHOAMI answers
- [ ] Anti-dronemon: first two VERSION/CLIENTINFO replies per interval fast-queued at server priority
- [ ] Auto-away cloaking: random-interval AWAY set/clear with persona-consistent messages (`irc-autoaway`); console idle auto-away (`dcc-autoaway`)
- [ ] Export per-persona kick/ban reason prefixes to the channel engine (wraith kickprefix/bankickprefix parity)
- [ ] CTCP CHAT: no special handling, no listener ever opens (regression test asserting zero listening sockets after CTCP CHAT)
- [ ] Leakage tests: replies never contain the bot's real version, real uname, actual uptime, or config-derived strings; all replies within one session belong to one persona
- [ ] Flood interaction: CTCP floods punished via flood-ctcp path, reply rate limited by scheduler
- [ ] Malformed CTCP fixtures (oversized, binary garbage) dropped per-line without crash
