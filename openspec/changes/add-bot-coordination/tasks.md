# Tasks: add-bot-coordination

- [ ] Role assignment: role table (voice 1, flood 3, op 1, deop 1, kick 2, ban 2, topic 1, limit 1, resolv 2, revenge 3, chanmode 1, protect 2, invite 1); round-robin over opped+linked bots with wrap preservation; rebalance every 10s and on membership/op events; net-shared role state
- [ ] Op cookies: HMAC-SHA256 keyed per channel+opper; per-opped-nick hash chars; timestamp + monotonic per-bot counter; `MODE #c +oo n1 n2 -b <cookie>` wire shape; 3900s slack; replay counters cleared on link; persisted counter survives restart
- [ ] Cookie validation failure paths: probabilistic kick of opped client, 1-in-7 kick of opper, deflag event, hijack alarm on self-op; distinct log messages per failure mode (slack/counter/hash/nocookie)
- [ ] `+fastop`/`+take` cookie skip
- [ ] `gi o` op requests: random-member nick+userhost verification, same-network and member-count checks, ≤2-hop preference, `op-requests` rate limit, `op-bots` cap, lag suppression
- [ ] `gi i` get-in: probabilistic responder election (in-bots), limit raise, ban removal for the requester, key relay `gi K`
- [ ] `mr` mass-mode fan-out: per-bot line share computation (bots/alines/slines/overlap options) with interleaved mixing
- [ ] Takeover defenses: mdop/mop thresholds (≥3) with protect-role kicks + deflag; manop discipline with warnings; fight-threshold netfight escalation (do_protect); revenge actions; the no-exemption rule (strict channels apply to everyone incl. owners)
- [ ] `kl` killed-bot counting with kill-threshold fleet escalation (+closed +bitch +backup)
- [ ] Tests: cookie forgery/replay fixtures, role rebalance convergence, three-bot coordination scenarios
