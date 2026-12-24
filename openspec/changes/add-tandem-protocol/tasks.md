# Tasks: add-tandem-protocol

- [x] Codec: UTF-8 newline framing, 8 KiB line cap (drop + rate-limited log), decimal integers — parser stress-tested (50k deterministic random inputs; the dedicated fuzz target lands with add-reliability-rules)
- [x] Command table (sorted, binary-search dispatch): v tb n u un el pi po ts l ul r t td c a pt j nc aw i p ct w cp lo e bye rc rr va vab s sb si gi mr rn kl cjoin cpart cset cycle down sj sp
- [x] Version handshake `v` (buildts, commit, fflags, role) before any state flows; reject/flag mismatched or malformed peer versions
- [x] Identity assertion `tb` with imposter rejection (SSH user suffix binding + nick displacement)
- [x] Topology: hub-authoritative tree (via/uplink/share/version per bot); `n`/`u`/`un` propagation; duplicate-in-chain rejection (single-hub star now; multi-hub trees land with add-bot-coordination)
- [x] Anti-spoof: verify nextbot(from) equals the receiving link; violations dropped + rate-limited "fake message" alerts (max 1 per 10s)
- [x] Keepalive `pi`/`po` with RTT per link; dead-link prune with subtree loss counts (bots + users counts land with add-state-store)
- [x] Timesync `ts` broadcast from hubs; consumers normalize log timestamps (plumbing-only in this change: `ts` parses/relays; broadcast cadence + consumers land with add-observability)
  (delivered by add-observability: the hub runs a 60s `ts <unix>`
  beacon to every linked bot; leaves keep the hub-minus-local offset
  and normalize forwarded `lo` stamps (lo::clock_offset/normalize);
  live-verified on the rig — leaves log `tandem frame from hub: ts …`
  and leaf metrics carry normalized timestamps)
- [x] Traceroute `t`/`td` with per-hop timing (message plumbing only; hop runtime lands with add-bot-coordination)
  (runtime: `rc trace` → the leaf replies `td <origin> <nick>@<ms>`
  stamped on its timesync-normalized clock; the hub's forwarder
  computes receipt−stamp (the per-hop return-leg ms), logs it to
  telemetry and the `t` console class; multi-hop relaying rides the
  td broadcast family when trees land)
- [x] Console relay: `c`/`a`/`pt`/`j`/`nc`/`aw`/`i` for web-console channels across the net (relay + delivery; web console consumers land with add-web-gui)
- [x] Notes `p` with `user@bot` routing and `sock:nick` targeting (routing/anti-spoof; runtime consumers land with add-irc-client)
- [x] Remote execution `rc`/`rr`: command allow-list enforced on the executing bot, originating identity + impersonated user flags checked both ends; die/restart/suicide/fleet-mass ops behind explicit opt-in (plumbing-only in this change; enforcement lands with add-bot-coordination)
  (delivered: the leaf's parse_rc is a strict allow-list (anything
  else → `unknown rc command` refusal) and rc frames execute only on
  `cmd@<own-nick>`; the hub side gates fleet commands behind
  ADMIN|OWNER|MASTER, and DANGEROUS words (die/restart/suicide/kill/
  shutdown/rehash/jump/update/rollback) additionally require
  confirm_dangerous=true — the explicit opt-in)
- [x] Log forwarding `lo` from leaves to hubs
- [x] Channel fleet ops `cjoin`/`cpart`/`cset`/`cycle`/`down`/`sj`/`sp` and escalation `kl` message plumbing
- [x] Integration test: two-node and three-node (via-hub) topologies exchange every command without loss or panic (7 topology tests + 8 SSH transport integration tests + live binary run: 2-bot leaf → hub handshake, announcements, RTT, graceful SIGTERM)
