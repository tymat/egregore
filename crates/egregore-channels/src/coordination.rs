//! Multi-bot coordination (openspec change `add-bot-coordination`;
//! FEATURES §9, wraith `irc.mod` coordination parity).
//!
//! Role tables, HMAC-SHA256 op cookies (the anti-hijack core), `gi`
//! request verification, `mr` mass-mode fan-out computation, and
//! takeover-defense thresholds — pure logic over injected state and
//! time, testable without a live botnet.

use std::collections::HashMap;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------
// Roles
// ---------------------------------------------------------------------

/// The coordination labor roles with wraith target counts
/// (`flags.cc` role table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Voice,
    Flood,
    Op,
    Deop,
    Kick,
    Ban,
    Topic,
    Limit,
    Resolv,
    Revenge,
    Chanmode,
    Protect,
    Invite,
}

impl Role {
    /// Wraith target counts per role.
    pub fn target(self) -> u32 {
        match self {
            Role::Voice => 1,
            Role::Flood => 3,
            Role::Op => 1,
            Role::Deop => 1,
            Role::Kick => 2,
            Role::Ban => 2,
            Role::Topic => 1,
            Role::Limit => 1,
            Role::Resolv => 2,
            Role::Revenge => 3,
            Role::Chanmode => 1,
            Role::Protect => 2,
            Role::Invite => 1,
        }
    }

    pub const ALL: [Role; 13] = [
        Role::Voice,
        Role::Flood,
        Role::Op,
        Role::Deop,
        Role::Kick,
        Role::Ban,
        Role::Topic,
        Role::Limit,
        Role::Resolv,
        Role::Revenge,
        Role::Chanmode,
        Role::Protect,
        Role::Invite,
    ];
}

/// Round-robin role assignment over the opped, linked bots with wrap
/// preservation (each bot keeps its slot across rebalances as long
/// as the membership does not change under it).
#[derive(Debug, Default)]
pub struct RoleTable {
    /// Stable bot order (link order).
    bots: Vec<String>,
    assignments: HashMap<Role, Vec<String>>,
}

impl RoleTable {
    /// Rebuild assignments for the current opped+linked bot list.
    /// The order of `bots` is preserved so wraps stay stable.
    pub fn rebalance(&mut self, bots: &[String]) {
        self.bots = bots.to_vec();
        for role in Role::ALL {
            let target = role.target() as usize;
            let mut holders = Vec::new();
            for slot in 0..target {
                if let Some(bot) = bots.get(slot.checked_rem(bots.len().max(1)).unwrap_or(0)) {
                    holders.push(bot.clone());
                }
            }
            self.assignments.insert(role, holders);
        }
    }

    /// Which bots hold `role`.
    pub fn holders(&self, role: Role) -> &[String] {
        self.assignments
            .get(&role)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Whether `bot` holds `role`.
    pub fn has(&self, bot: &str, role: Role) -> bool {
        self.holders(role)
            .iter()
            .any(|holder| holder.eq_ignore_ascii_case(bot))
    }

    /// The bots participating (stable order).
    pub fn bots(&self) -> &[String] {
        &self.bots
    }
}

// ---------------------------------------------------------------------
// Op cookies
// ---------------------------------------------------------------------

/// Cookie timestamp slack (wraith: ~65 minutes).
pub const COOKIE_SLACK: Duration = Duration::from_secs(3900);

/// A forged cookie ready for the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    /// Unix seconds when forged.
    pub ts: u64,
    /// Per-bot monotonic counter.
    pub counter: u32,
    /// Hash chars for each nick being opped.
    pub nick_hashes: Vec<u8>,
    /// HMAC-SHA256 over the payload.
    pub mac: [u8; 32],
}

/// HMAC-SHA256 (dependency-light local helper). The InvalidLength
/// error is unreachable for HMAC but handled defensively.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = match <Hmac<sha2::Sha256> as Mac>::new_from_slice(key) {
        Ok(mac) => mac,
        Err(_) => return [0u8; 32],
    };
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut bytes = [0u8; 32];
    for (slot, b) in bytes.iter_mut().zip(out.iter()) {
        *slot = *b;
    }
    bytes
}

/// Cookie encoding: `ts.counter.hex(nick_hashes).hex(mac)` — compact,
/// IRC-safe (alphanumeric + dots).
pub fn encode_cookie(cookie: &Cookie) -> String {
    let hashes: String = cookie
        .nick_hashes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mac: String = cookie.mac.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}.{}.{hashes}.{mac}", cookie.ts, cookie.counter)
}

/// Parse + verify a cookie. Returns the failure mode or the cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieCheck {
    Ok(Box<Cookie>),
    /// Malformed encoding.
    BadFormat,
    /// HMAC mismatch.
    BadMac,
    /// Outside the 3900s slack.
    Stale,
    /// Counter not above the last seen for that bot (replay).
    Replayed,
}

/// Verify a wire cookie: `ts.counter.hashes.mac`.
pub fn verify_cookie(
    wire: &str,
    key: &[u8],
    now_unix: u64,
    last_counter: Option<u32>,
) -> CookieCheck {
    let mut parts = wire.split('.');
    let (Some(ts), Some(counter), Some(hashes), Some(mac)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return CookieCheck::BadFormat;
    };
    if parts.next().is_some() {
        return CookieCheck::BadFormat;
    }
    let Ok(ts) = ts.parse::<u64>() else {
        return CookieCheck::BadFormat;
    };
    let Ok(counter) = counter.parse::<u32>() else {
        return CookieCheck::BadFormat;
    };
    let mac = match hex_32(mac) {
        Some(mac) => mac,
        None => return CookieCheck::BadFormat,
    };
    // Nick hash chars: 2 hex digits each.
    let mut nick_hashes = Vec::new();
    if hashes.len() % 2 != 0 {
        return CookieCheck::BadFormat;
    }
    let (pairs, _remainder) = hashes.as_bytes().as_chunks::<2>();
    for &[hi, lo] in pairs {
        match ((hi as char).to_digit(16), (lo as char).to_digit(16)) {
            (Some(hi), Some(lo)) => nick_hashes.push(((hi << 4) | lo) as u8),
            _ => return CookieCheck::BadFormat,
        }
    }
    let cookie = Cookie {
        ts,
        counter,
        nick_hashes,
        mac,
    };
    // HMAC over the payload.
    let payload = format!("{ts}.{counter}.{}", encode_nick_hashes(&cookie.nick_hashes));
    let expected = hmac_sha256(key, payload.as_bytes());
    if expected != cookie.mac {
        return CookieCheck::BadMac;
    }
    // Timestamp slack.
    let drift = now_unix.abs_diff(cookie.ts);
    if drift > COOKIE_SLACK.as_secs() {
        return CookieCheck::Stale;
    }
    // Replay: the counter must advance.
    if let Some(last) = last_counter {
        if cookie.counter <= last {
            return CookieCheck::Replayed;
        }
    }
    CookieCheck::Ok(Box::new(cookie))
}

fn encode_nick_hashes(hashes: &[u8]) -> String {
    hashes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _remainder) = bytes.as_chunks::<2>();
    for (slot, &[hi, lo]) in out.iter_mut().zip(pairs.iter()) {
        let hi = (hi as char).to_digit(16)?;
        let lo = (lo as char).to_digit(16)?;
        *slot = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// The cookie machinery for one bot (forge side).
pub struct CookieForger {
    key: Vec<u8>,
    counter: u32,
}

impl CookieForger {
    pub fn new(key: &[u8]) -> Self {
        CookieForger {
            key: key.to_vec(),
            counter: 0,
        }
    }

    /// Forge a cookie for the given nicks. The per-nick hash char is
    /// the first byte of HMAC(key, nick) — verifiable without
    /// knowing the full nick list in advance.
    pub fn forge(&mut self, nicks: &[&str], ts: u64) -> (Cookie, String) {
        self.counter = self.counter.saturating_add(1);
        let nick_hashes: Vec<u8> = nicks
            .iter()
            .map(|nick| {
                let mac = hmac_sha256(&self.key, nick.as_bytes());
                *mac.first().unwrap_or(&0)
            })
            .collect();
        let payload = format!(
            "{}.{}.{}",
            ts,
            self.counter,
            encode_nick_hashes(&nick_hashes)
        );
        let mac = hmac_sha256(&self.key, payload.as_bytes());
        let cookie = Cookie {
            ts,
            counter: self.counter,
            nick_hashes: nick_hashes.clone(),
            mac,
        };
        let wire = encode_cookie(&cookie);
        (cookie, wire)
    }

    /// The current counter (persist this across restarts).
    pub fn counter(&self) -> u32 {
        self.counter
    }

    /// Restore a persisted counter (replay protection across
    /// restarts; cleared on fresh links).
    pub fn restore_counter(&mut self, counter: u32) {
        self.counter = counter;
    }
}

/// The wire shape for an op-with-cookie: `MODE #c +oo n1 n2 -b
/// <cookie>` — the cookie rides as a "ban removal".
pub fn op_cookie_mode_line(channel: &str, nicks: &[&str], cookie_wire: &str) -> String {
    let flags = format!("+{}o", "o".repeat(nicks.len().saturating_sub(1)));
    let targets = nicks.join(" ");
    format!("MODE {channel} {flags} {targets} -b {cookie_wire}")
}

// ---------------------------------------------------------------------
// Takeover defenses
// ---------------------------------------------------------------------

/// Mass-deop / mass-op detection: ≥3 victims within the window.
pub const MASS_THRESHOLD: u32 = 3;
/// Mass-event window.
pub const MASS_WINDOW: Duration = Duration::from_secs(10);
/// Killed-bot fleet escalation threshold.
pub const KILL_THRESHOLD: u32 = 3;

/// One channel's deop/op event tracker for mass detection.
#[derive(Debug, Default)]
pub struct MassTracker {
    /// (source, victim, when) — per source.
    events: HashMap<String, Vec<(String, Instant)>>,
}

impl MassTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a deop/op by `source` of `victim`; `true` when the
    /// source crosses the mass threshold.
    pub fn record(&mut self, source: &str, victim: &str, now: Instant) -> bool {
        let entry = self.events.entry(source.to_string()).or_default();
        entry.retain(|(_, at)| now.saturating_duration_since(*at) <= MASS_WINDOW);
        entry.push((victim.to_string(), now));
        u32::try_from(entry.len()).unwrap_or(u32::MAX) >= MASS_THRESHOLD
    }

    /// Forget a source (they left / were handled).
    pub fn forget(&mut self, source: &str) {
        self.events.remove(source);
    }
}

// ---------------------------------------------------------------------
// `mr` mass-mode fan-out
// ---------------------------------------------------------------------

/// Split a mass-mode list of changes across participating bots,
/// interleaved: each bot sends `share` targets per line, and the
/// shares interleave so the fleet's lines mix on the wire.
pub fn mass_mode_shares(
    bots: &[String],
    targets: &[String],
    mode: char,
    channel: &str,
    modes_per_line: usize,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if bots.is_empty() || targets.is_empty() {
        return out;
    }
    let modes_per_line = modes_per_line.max(1);
    // Round-robin the targets across the bots.
    let mut per_bot: Vec<Vec<String>> = vec![Vec::new(); bots.len()];
    for (i, target) in targets.iter().enumerate() {
        if let Some(bucket) = per_bot.get_mut(i.checked_rem(bots.len()).unwrap_or(0)) {
            bucket.push(target.clone());
        }
    }
    for (bot, bucket) in bots.iter().zip(per_bot.iter()) {
        for chunk in bucket.chunks(modes_per_line) {
            let flags = format!("+{}", mode.to_string().repeat(chunk.len()));
            out.push((
                bot.clone(),
                format!("MODE {channel} {flags} {}", chunk.join(" ")),
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------
// `gi` op-request verification
// ---------------------------------------------------------------------

/// One bot's view of a channel (for anti-hijack cross-checks).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelView {
    pub network: String,
    /// Non-split member count.
    pub members: u32,
    /// A random member's nick!user@host (the shared probe).
    pub probe: String,
}

/// Why a `gi o` request was refused (or accepted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GiVerdict {
    /// Views agree: grant the op request.
    Grant,
    /// Different networks — the request is stale or foreign.
    NetworkMismatch,
    /// Member counts differ beyond split noise — possible hijack.
    MemberCountMismatch,
    /// The random member probe does not match — definite hijack.
    ProbeMismatch,
}

/// Cross-check a requester's view against ours (wraith `gi o`
/// anti-hijack verification: same network, equal non-split member
/// counts, matching random-member nick+userhost).
pub fn verify_gi(requester: &ChannelView, responder: &ChannelView) -> GiVerdict {
    if !requester.network.eq_ignore_ascii_case(&responder.network) {
        return GiVerdict::NetworkMismatch;
    }
    if requester.members != responder.members {
        return GiVerdict::MemberCountMismatch;
    }
    if !requester.probe.eq_ignore_ascii_case(&responder.probe) {
        return GiVerdict::ProbeMismatch;
    }
    GiVerdict::Grant
}

/// Whether an op request should be suppressed for lag (wraith
/// `lag_threshold` default 15s blocks opreq).
pub fn lag_suppressed(lag_secs: u32, threshold: u32) -> bool {
    lag_secs > threshold
}

// ---------------------------------------------------------------------
// Coordination bridge vocabulary
// ---------------------------------------------------------------------

/// Wraith defaults that ride the tandem bridge: `op-requests` is a
/// 2-per-5s rate on asking for ops, `op-bots` caps how many bots are
/// asked per request, `in-bots` is the expected get-in responder
/// count (probabilistic election target), `lag-threshold` suppresses
/// op requests on laggy links, and roles rebalance every 10s.
pub const OP_REQUESTS_MAX: u32 = 2;
pub const OP_REQUESTS_WINDOW: Duration = Duration::from_secs(5);
pub const OP_BOTS: u32 = 1;
pub const IN_BOTS: u32 = 2;
pub const LAG_THRESHOLD: u32 = 15;
pub const REBALANCE_INTERVAL: Duration = Duration::from_secs(10);

/// Engine → driver: a coordination occurrence the leaf runtime
/// translates into a tandem frame (or a local share) — defined here
/// so the engine stays independent of the botnet crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordEvent {
    /// `gi o <chan> <net> <members> <probe>` — ask the net for ops
    /// (our channel view attached for anti-hijack verification).
    OpRequest { channel: String, view: ChannelView },
    /// `gi i <chan> <userhost>` — get-in request for a locked channel.
    GetIn { channel: String, userhost: String },
    /// `gi K <chan> <key>` — key relay to a bot that requested
    /// get-in.
    KeyRelay { channel: String, key: String },
    /// `mr <chan> <line>` — one mass-mode share destined for another
    /// bot (our own share is a local `Action::Send`).
    MrShare {
        to: String,
        channel: String,
        line: String,
    },
    /// `kl <nick>` — a fleet bot was KILLed; the hub counts toward
    /// the kill-threshold escalation.
    Killed { nick: String },
    /// `df <chan> <policy>` — deflag recommendation (mdop/mop/
    /// cookie-failure policy name) routed through the hub.
    Deflag { channel: String, policy: String },
}

/// Driver → engine: a coordination message decoded from a tandem
/// frame, ready for the engine's decision logic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordInput {
    /// `gi o` from `from` with their channel view.
    GiO {
        from: String,
        channel: String,
        view: ChannelView,
    },
    /// `gi i` from `from` (their userhost attached so bans can be
    /// matched).
    GiI {
        from: String,
        channel: String,
        userhost: String,
    },
    /// `gi K` from `from`: the channel key for our pending re-entry.
    GiK {
        from: String,
        channel: String,
        key: String,
    },
    /// `mr` share addressed to us: execute this MODE line.
    MrShare { line: String },
    /// The hub crossed the kill threshold and locked the fleet down
    /// (the new flags arrive via the state delta; this is the
    /// announcement).
    KlEscalated { dead: u32 },
}

/// The `op-requests` rate limiter (wraith default 2 per 5s).
pub struct OpRequestGate {
    window: Duration,
    max: u32,
    events: Vec<Instant>,
}

impl OpRequestGate {
    pub fn new(max: u32, window: Duration) -> Self {
        OpRequestGate {
            window,
            max,
            events: Vec::new(),
        }
    }

    /// Whether a new request is allowed (and is recorded).
    pub fn allow(&mut self, now: Instant) -> bool {
        self.events
            .retain(|at| now.saturating_duration_since(*at) <= self.window);
        if u32::try_from(self.events.len()).unwrap_or(u32::MAX) >= self.max {
            return false;
        }
        self.events.push(now);
        true
    }
}

// ---------------------------------------------------------------------
// `kl` killed-bot escalation
// ---------------------------------------------------------------------

/// Whether dead-bot counts warrant the fleet-wide defensive posture
/// (`+closed +bitch +backup` at `kill-threshold`).
pub fn should_escalate(dead_bots: u32) -> bool {
    dead_bots >= KILL_THRESHOLD
}

/// The defensive flag set applied on escalation.
pub fn escalation_flags(base: u64) -> u64 {
    use crate::flags::ChanFlags;
    base | ChanFlags::CLOSED | ChanFlags::BITCH | ChanFlags::BACKUP
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn role_targets_match_wraith() {
        assert_eq!(Role::Voice.target(), 1);
        assert_eq!(Role::Flood.target(), 3);
        assert_eq!(Role::Kick.target(), 2);
        assert_eq!(Role::Ban.target(), 2);
        assert_eq!(Role::Revenge.target(), 3);
        assert_eq!(Role::Protect.target(), 2);
        assert_eq!(Role::Resolv.target(), 2);
    }

    #[test]
    fn role_rebalance_round_robin_and_stability() {
        let mut table = RoleTable::default();
        let bots: Vec<String> = ["a", "b", "c"].map(str::to_string).into();
        table.rebalance(&bots);
        // Single-target roles go to the first bot.
        assert_eq!(table.holders(Role::Voice), &["a".to_string()]);
        // Two-target roles wrap: a, b.
        assert_eq!(
            table.holders(Role::Kick),
            &["a".to_string(), "b".to_string()]
        );
        // Three-target roles cover everyone.
        assert!(table.has("c", Role::Flood));
        assert!(!table.has("c", Role::Voice));
        // Rebalancing with the same list keeps assignments stable.
        table.rebalance(&bots);
        assert_eq!(table.holders(Role::Voice), &["a".to_string()]);
        // A departed holder is replaced by the wrap.
        let bots: Vec<String> = ["x", "b", "c"].map(str::to_string).into();
        table.rebalance(&bots);
        assert_eq!(table.holders(Role::Voice), &["x".to_string()]);
        // A single bot holds everything.
        table.rebalance(&["solo".to_string()]);
        assert_eq!(table.holders(Role::Flood).len(), 3);
        assert!(table.holders(Role::Flood).iter().all(|b| b == "solo"));
    }

    #[test]
    fn cookie_round_trip_and_verification() {
        let mut forger = CookieForger::new(b"channel-secret");
        let (cookie, wire) = forger.forge(&["nicky", "other"], 1_000_000);
        assert_eq!(cookie.counter, 1);
        assert_eq!(cookie.nick_hashes.len(), 2);
        assert!(wire.starts_with("1000000.1."));
        // Verify with the same key and a fresh counter map.
        match verify_cookie(&wire, b"channel-secret", 1_000_010, None) {
            CookieCheck::Ok(parsed) => {
                assert_eq!(parsed.counter, 1);
                assert_eq!(parsed.nick_hashes, cookie.nick_hashes);
            }
            other => panic!("expected Ok, got {other:?}"),
        }
        // Wrong key → BadMac.
        assert_eq!(
            verify_cookie(&wire, b"other-key", 1_000_010, None),
            CookieCheck::BadMac
        );
        // Stale: outside the slack.
        assert_eq!(
            verify_cookie(&wire, b"channel-secret", 1_000_000 + 3901, None),
            CookieCheck::Stale
        );
        // Replay: counter not advancing.
        assert_eq!(
            verify_cookie(&wire, b"channel-secret", 1_000_010, Some(1)),
            CookieCheck::Replayed
        );
        // A fresh cookie with an advancing counter verifies against
        // the replay map.
        let (_, wire2) = forger.forge(&["nicky"], 1_000_020);
        match verify_cookie(&wire2, b"channel-secret", 1_000_030, Some(1)) {
            CookieCheck::Ok(parsed) => assert_eq!(parsed.counter, 2),
            other => panic!("expected Ok, got {other:?}"),
        }
        // But it replays against a seen counter.
        assert_eq!(
            verify_cookie(&wire2, b"channel-secret", 1_000_030, Some(2)),
            CookieCheck::Replayed
        );
        // Malformed shapes.
        for bad in ["", "junk", "1.2.xx.zz", "1.2.aa", "1.2.aa.bb.cc"] {
            assert!(
                matches!(
                    verify_cookie(bad, b"channel-secret", 1_000_000, None),
                    CookieCheck::BadFormat
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn cookie_counter_survives_restore() {
        let mut forger = CookieForger::new(b"k");
        let _ = forger.forge(&["a"], 1);
        let _ = forger.forge(&["a"], 2);
        assert_eq!(forger.counter(), 2);
        let mut revived = CookieForger::new(b"k");
        revived.restore_counter(2);
        let (cookie, _) = revived.forge(&["a"], 3);
        assert_eq!(cookie.counter, 3);
    }

    #[test]
    fn op_cookie_wire_shape() {
        let line = op_cookie_mode_line("#c", &["n1", "n2"], "1.2.ab.cd");
        assert_eq!(line, "MODE #c +oo n1 n2 -b 1.2.ab.cd");
        assert_eq!(
            op_cookie_mode_line("#c", &["solo"], "1.2.ab.cd"),
            "MODE #c +o solo -b 1.2.ab.cd"
        );
    }

    #[test]
    fn mass_threshold_detection() {
        let mut tracker = MassTracker::new();
        let now = Instant::now();
        assert!(!tracker.record("m", "v1", now));
        assert!(!tracker.record("m", "v2", now));
        assert!(tracker.record("m", "v3", now));
        // Distinct victims only count once each.
        assert!(!tracker.record("other", "v1", now));
        // The window slides.
        let later = now + MASS_WINDOW + Duration::from_secs(1);
        assert!(!tracker.record("m", "v4", later));
        tracker.forget("m");
        assert!(!tracker.record("m", "v5", later));
    }

    #[test]
    fn gi_verification_paths() {
        let mine = ChannelView {
            network: "EFnet".to_string(),
            members: 42,
            probe: "bob!b@10.0.0.1".to_string(),
        };
        let same = mine.clone();
        assert_eq!(verify_gi(&same, &mine), GiVerdict::Grant);
        // Different network.
        let mut other = mine.clone();
        other.network = "DALnet".to_string();
        assert_eq!(verify_gi(&other, &mine), GiVerdict::NetworkMismatch);
        // Member-count drift.
        let mut other = mine.clone();
        other.members = 41;
        assert_eq!(verify_gi(&other, &mine), GiVerdict::MemberCountMismatch);
        // Probe mismatch (case-insensitive nick/host compare).
        let mut other = mine.clone();
        other.probe = "eve!b@10.0.0.1".to_string();
        assert_eq!(verify_gi(&other, &mine), GiVerdict::ProbeMismatch);
        let mut other = mine.clone();
        other.probe = "BOB!b@10.0.0.1".to_string();
        assert_eq!(verify_gi(&other, &mine), GiVerdict::Grant);
    }

    #[test]
    fn lag_and_rate_gates() {
        assert!(lag_suppressed(16, 15));
        assert!(!lag_suppressed(15, 15));
        let mut gate = OpRequestGate::new(3, Duration::from_secs(30));
        let now = Instant::now();
        assert!(gate.allow(now));
        assert!(gate.allow(now));
        assert!(gate.allow(now));
        assert!(!gate.allow(now));
        assert!(gate.allow(now + Duration::from_secs(31)));
    }

    #[test]
    fn kl_escalation_thresholds() {
        assert!(!should_escalate(2));
        assert!(should_escalate(3));
        assert!(should_escalate(9));
        use crate::flags::ChanFlags;
        let flags = escalation_flags(ChanFlags::defaults());
        assert!(flags & ChanFlags::CLOSED != 0);
        assert!(flags & ChanFlags::BITCH != 0);
        assert!(flags & ChanFlags::BACKUP != 0);
        // Defaults survive.
        assert!(flags & ChanFlags::ENFORCEBANS != 0);
    }

    #[test]
    fn mass_mode_shares_interleave() {
        let bots: Vec<String> = ["b1", "b2"].map(str::to_string).into();
        let targets: Vec<String> = (0..6).map(|i| format!("t{i}")).collect();
        let shares = mass_mode_shares(&bots, &targets, 'o', "#c", 4);
        // b1 gets t0,t2,t4; b2 gets t1,t3,t5 — one line each (≤4).
        assert_eq!(shares.len(), 2);
        assert!(shares[0].1.contains("t0 t2 t4"), "{shares:?}");
        assert!(shares[1].1.contains("t1 t3 t5"), "{shares:?}");
        assert_eq!(shares[0].0, "b1");
        // Many targets split into MODES-sized lines.
        let targets: Vec<String> = (0..10).map(|i| format!("t{i}")).collect();
        let shares = mass_mode_shares(&bots, &targets, 'v', "#c", 4);
        for (_, line) in &shares {
            let flag_len = line.split(' ').nth(2).map(str::len).unwrap_or(0);
            assert!(flag_len <= 5, "{line}");
        }
    }
}
