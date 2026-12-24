# Tasks: add-tandem-protocol

- [x] Codec: UTF-8 newline framing, 8 KiB line cap (drop + rate-limited log), decimal integers — parser stress-tested (50k deterministic random inputs; the dedicated fuzz target lands with add-reliability-rules)
- [x] Command table (sorted, binary-search dispatch): v tb n u un el pi po ts l ul r t td c a pt j nc aw i p ct w cp lo e bye rc rr va vab s sb si gi mr rn kl cjoin cpart cset cycle down sj sp
- [x] Version handshake `v` (buildts, commit, fflags, role) before any state flows; reject/flag mismatched or malformed peer versions
- [x] Identity assertion `tb` with imposter rejection (SSH user suffix binding + nick displacement)
- [x] Topology: hub-authoritative tree (via/uplink/share/version per bot); `n`/`u`/`un` propagation; duplicate-in-chain rejection (single-hub star now; multi-hub trees land with add-bot-coordination)
- [x] Anti-spoof: verify nextbot(from) equals the receiving link; violations dropped + rate-limited "fake message" alerts (max 1 per 10s)
- [x] Keepalive `pi`/`po` with RTT per link; dead-link prune with subtree loss counts (bots + users counts land with add-state-store)
- [ ] Timesync `ts` broadcast from hubs; consumers normalize log timestamps (plumbing-only in this change: `ts` parses/relays; broadcast cadence + consumers land with add-observability)
- [ ] Traceroute `t`/`td` with per-hop timing (message plumbing only; hop runtime lands with add-bot-coordination)
- [x] Console relay: `c`/`a`/`pt`/`j`/`nc`/`aw`/`i` for web-console channels across the net (relay + delivery; web console consumers land with add-web-gui)
- [x] Notes `p` with `user@bot` routing and `sock:nick` targeting (routing/anti-spoof; runtime consumers land with add-irc-client)
- [ ] Remote execution `rc`/`rr`: command allow-list enforced on the executing bot, originating identity + impersonated user flags checked both ends; die/restart/suicide/fleet-mass ops behind explicit opt-in (plumbing-only in this change; enforcement lands with add-bot-coordination)
- [x] Log forwarding `lo` from leaves to hubs
- [x] Channel fleet ops `cjoin`/`cpart`/`cset`/`cycle`/`down`/`sj`/`sp` and escalation `kl` message plumbing
- [x] Integration test: two-node and three-node (via-hub) topologies exchange every command without loss or panic (7 topology tests + 8 SSH transport integration tests + live binary run: 2-bot leaf → hub handshake, announcements, RTT, graceful SIGTERM)
