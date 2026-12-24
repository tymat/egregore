# Tasks: add-bot-coordination

- [x] Role assignment: role table (voice 1, flood 3, op 1, deop 1, kick 2, ban 2, topic 1, limit 1, resolv 2, revenge 3, chanmode 1, protect 2, invite 1); round-robin over opped+linked bots with wrap preservation (coordination::RoleTable). Net-shared role state + the 10s rebalance timer ride the tandem bridge (follow-up below)
- [x] Op cookies: HMAC-SHA256 keyed per channel; per-opped-nick hash chars; timestamp + monotonic per-bot counter; `MODE #c +oo n1 n2 -b <cookie>` wire shape (op_cookie_mode_line); 3900s slack; replay counters (engine tracks per-bot; CookieForger counter restore survives restart; cleared on link rides the tandem bridge)
- [x] Cookie validation failure paths in the engine (check_op_cookie): 1-in-7 kick of the opper, hijack alarm, distinct logs per failure mode (BadFormat/BadMac/Stale/Replayed); +fastop/take channels skip. Probabilistic opped-client kick and the hub-routed deflag event land with the tandem bridge
- [x] `+fastop` cookie skip (engine + tests)
- [ ] `gi o` op requests: random-member nick+userhost verification, same-network and member-count checks, ≤2-hop preference, `op-requests` rate limit, `op-bots` cap, lag suppression
- [ ] `gi i` get-in: probabilistic responder election (in-bots), limit raise, ban removal for the requester, key relay `gi K`
- [ ] `mr` mass-mode fan-out: per-bot line share computation (bots/alines/slines/overlap options) with interleaved mixing
- [x] Takeover defenses (engine): mdop/mop thresholds (≥3 in 10s, MassTracker) with kicks + deflag recommendation logs; revenge actions (deop-of-bot policy path in add-channel-engine). Remaining: manop discipline warnings, fight-threshold netfight escalation, the no-exemption manop rule — with the tandem bridge
- [ ] `kl` killed-bot counting with kill-threshold fleet escalation (+closed +bitch +backup)
- [ ] Tests: cookie forgery/replay fixtures, role rebalance convergence, three-bot coordination scenarios
