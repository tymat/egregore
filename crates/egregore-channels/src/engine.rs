//! The channel enforcement engine (openspec change
//! `add-channel-engine`): consumes IRC client events, decides
//! enforcement actions against the shared state replica, and emits
//! scheduled outbound lines.
//!
//! Pure decision logic over injected time and a pluggable random
//! source — every path is per-event isolated (a hostile line can
//! produce actions or a logged drop, never a panic or wedged
//! channel state).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use egregore_core::mask;
use egregore_store::doc::{Channel, Mask, MaskKind, StateDocument, UserRecord};

use crate::flags::ChanFlags;
use crate::flood::{caps_offense, color_offense, FloodSpec, FloodTracker, MassClass, UserClass};
use crate::limit::{AutoLimiter, LimiterConfig};
use crate::settings::flood_setting;

/// An outbound action the driver should take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Queue `line` on `dest`.
    Send { dest: &'static str, line: String },
    /// Log a diagnostic (rate-limited by the driver).
    Log(String),
    /// A coordination occurrence: the leaf driver translates it into
    /// tandem frames (gi/mr/kl/df) on the botnet bridge.
    Coord(crate::coordination::CoordEvent),
    /// RBL check on join (add-channel-engine): the driver resolves
    /// the reverse-IP walk off the hot path and applies a timed ban
    /// on a positive listing. Zones + ban minutes come from the
    /// channel settings at emission.
    Rbl {
        channel: String,
        nick: String,
        host: String,
        zones: Vec<String>,
        minutes: u32,
    },
}

/// One channel member as seen on IRC.
#[derive(Debug, Clone, Default)]
pub struct Member {
    pub user: String,
    pub host: String,
    pub opped: bool,
    pub voiced: bool,
    /// EVOICE punishment state (kept devoiced).
    pub evoice: bool,
    /// Split-retention timestamp (None = not split).
    pub split_since: Option<Instant>,
}

impl Member {
    pub fn userhost(&self, nick: &str) -> String {
        format!("{nick}!{}@{}", self.user, self.host)
    }
}

/// Per-channel runtime state.
pub struct ChannelRuntime {
    /// Lowercased channel name (state key).
    pub key: String,
    pub members: HashMap<String, Member>,
    pub flood: FloodTracker,
    pub limiter: AutoLimiter,
    /// Whether end-of-WHO bring-up completed.
    pub active: bool,
    /// Whether we are opped (from our own +o / mode lines).
    pub me_op: bool,
    /// Split-retained member count mirror.
    split_members: u32,
    /// The channel's live ban list (server-set inventory).
    pub live_bans: Vec<String>,
}

impl ChannelRuntime {
    fn new(key: String) -> Self {
        ChannelRuntime {
            key,
            members: HashMap::new(),
            flood: FloodTracker::new(),
            limiter: AutoLimiter::new(),
            active: false,
            me_op: false,
            split_members: 0,
            live_bans: Vec::new(),
        }
    }
}

/// Random source (bitch-method randomization); injectable for
/// deterministic tests. `Sync` so `&Engine` stays sendable across
/// awaits in async drivers.
pub trait Rng: Send + Sync {
    /// Uniform 0..=max.
    fn below(&mut self, max: u32) -> u32;
}

/// Default RNG (xorshift seeded from the clock).
#[derive(Debug, Clone)]
pub struct DefaultRng(u64);

impl DefaultRng {
    pub fn new() -> Self {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E3779B97F4A7C15);
        DefaultRng(seed | 1)
    }
}

impl Default for DefaultRng {
    fn default() -> Self {
        Self::new()
    }
}

impl Rng for DefaultRng {
    fn below(&mut self, max: u32) -> u32 {
        if max == 0 {
            return 0;
        }
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        u32::try_from(self.0.checked_rem(u64::from(max)).unwrap_or(0)).unwrap_or(0)
    }
}

/// The engine. Holds runtime state per channel and reacts to IRC
/// events; channel *policy* (flags/settings/masks) is read from the
/// replica snapshot passed with each event batch.
pub struct Engine {
    pub my_nick: String,
    channels: HashMap<String, ChannelRuntime>,
    rng: Box<dyn Rng>,
    /// INVITE flood guard (count + window anchor).
    invite_count: u32,
    last_invite: Option<Instant>,
    /// Per-channel cookie keys (hex, from the `cookie-key`
    /// setting — absent ⇒ fastop behavior).
    cookie_keys: HashMap<String, Vec<u8>>,
    /// Cookie forgers per channel (the forge side of the same key).
    forgers: HashMap<String, crate::coordination::CookieForger>,
    /// Last verified cookie counter per opping bot (replay guard).
    cookie_counters: HashMap<String, u32>,
    /// Mass deop/op trackers per channel.
    mass: HashMap<String, crate::coordination::MassTracker>,
    /// The IRC network name from registration (gi verification).
    network: Option<String>,
    /// Observed link lag in seconds (op-request suppression).
    lag_secs: u32,
    /// Our own nick!user@host once observed (get-in requests).
    my_userhost: Option<String>,
    /// `op-requests` gates per channel (2 per 5s, wraith default).
    op_gates: HashMap<String, crate::coordination::OpRequestGate>,
    /// The linked net (link order; ourselves included by the driver).
    net_bots: Vec<String>,
    /// Role division over the net (10s rebalance cadence).
    roles: crate::coordination::RoleTable,
    last_rebalance: Option<Instant>,
    /// Keys relayed via `gi K` for pending re-entries.
    join_keys: HashMap<String, String>,
    /// Netfight counters per channel (count, window anchor) — the
    /// sweep evaluates once a minute (wraith `fighting`).
    fights: HashMap<String, (u32, Instant)>,
    /// Slowjoin in flight (add-channel-engine fleet ops): channels
    /// we have asked to join and not yet seen our own JOIN for.
    pending_joins: std::collections::HashSet<String>,
}

impl Engine {
    pub fn new(my_nick: &str) -> Self {
        Engine {
            my_nick: my_nick.to_string(),
            channels: HashMap::new(),
            rng: Box::new(DefaultRng::new()),
            invite_count: 0,
            last_invite: None,
            cookie_keys: HashMap::new(),
            forgers: HashMap::new(),
            cookie_counters: HashMap::new(),
            mass: HashMap::new(),
            network: None,
            lag_secs: 0,
            my_userhost: None,
            op_gates: HashMap::new(),
            net_bots: Vec::new(),
            roles: crate::coordination::RoleTable::default(),
            last_rebalance: None,
            join_keys: HashMap::new(),
            fights: HashMap::new(),
            pending_joins: std::collections::HashSet::new(),
        }
    }

    /// Injectable RNG (tests).
    pub fn with_rng(mut self, rng: Box<dyn Rng>) -> Self {
        self.rng = rng;
        self
    }

    /// The registered network name (gi verification compares it).
    pub fn set_network(&mut self, network: &str) {
        self.network = Some(network.to_string());
    }

    /// Observed link lag (op requests are suppressed past the
    /// lag threshold).
    pub fn set_lag(&mut self, secs: u32) {
        self.lag_secs = secs;
    }

    /// Our own nick!user@host once seen on the wire (get-in
    /// requests carry it so responders can match bans).
    pub fn set_my_userhost(&mut self, userhost: &str) {
        self.my_userhost = Some(userhost.to_string());
    }

    /// The linked net changed (link/unlink/relink): rebuild the role
    /// table. The driver includes ourselves; an empty list drops the
    /// engine back to single-bot behavior (we hold every role).
    pub fn set_net_bots(&mut self, bots: Vec<String>) {
        let bots = if bots.is_empty() {
            vec![self.my_nick.clone()]
        } else {
            bots
        };
        let changed = bots.len() != self.net_bots.len()
            || bots
                .iter()
                .zip(self.net_bots.iter())
                .any(|(a, b)| !a.eq_ignore_ascii_case(b));
        if !changed {
            return;
        }
        self.net_bots = bots.clone();
        self.roles.rebalance(&bots);
        // Replay counters are cleared on link (fresh trust).
        self.cookie_counters.clear();
    }

    /// Whether we hold `role` under the current net division of
    /// labor (single-bot nets hold everything).
    pub fn holds_role(&self, role: crate::coordination::Role) -> bool {
        if self.net_bots.is_empty() {
            return true;
        }
        self.roles.has(&self.my_nick, role)
    }

    /// Cookie replay counters cleared (session relink).
    pub fn clear_cookie_counters(&mut self) {
        self.cookie_counters.clear();
    }

    /// Whether `nick` is one of the linked net bots.
    fn is_net_bot(&self, nick: &str) -> bool {
        self.net_bots
            .iter()
            .any(|bot| bot.eq_ignore_ascii_case(nick))
    }

    /// The opped member nicks of a channel (snapshot — used where a
    /// `&mut self` runtime borrow would collide with net_bots).
    fn opped_nicks(&mut self, channel: &str) -> Vec<String> {
        self.runtime(channel)
            .members
            .iter()
            .filter(|(_, member)| member.opped)
            .map(|(nick, _)| nick.clone())
            .collect()
    }

    /// A one-line fleet status (the `rc status` reply).
    pub fn status_line(&self) -> String {
        let active = self
            .channels
            .values()
            .filter(|runtime| runtime.active)
            .count();
        let opped = self
            .channels
            .values()
            .filter(|runtime| runtime.me_op)
            .count();
        let members: usize = self
            .channels
            .values()
            .map(|runtime| runtime.members.len())
            .sum();
        format!(
            "net={} channels={} active={} opped={} members={} lag={}s netbots={}",
            self.network.as_deref().unwrap_or("?"),
            self.channels.len(),
            active,
            opped,
            members,
            self.lag_secs,
            self.net_bots.len()
        )
    }

    fn runtime(&mut self, key: &str) -> &mut ChannelRuntime {
        let key = key.to_ascii_lowercase();
        self.channels
            .entry(key.clone())
            .or_insert_with(|| ChannelRuntime::new(key))
    }

    /// The channel's policy view from the replica (None = unknown
    /// channel — we are not supposed to be there).
    fn policy<'a>(doc: &'a StateDocument, key: &str) -> Option<&'a Channel> {
        doc.channels.get(&StateDocument::channel_key(key))
    }

    // -----------------------------------------------------------------
    // Membership events
    // -----------------------------------------------------------------

    /// Our own JOIN: bring-up (the driver's WHOX chain enumerates;
    /// we mark pending and set the limiter baseline).
    pub fn on_self_join(&mut self, channel: &str, doc: &StateDocument) -> Vec<Action> {
        let runtime = self.runtime(channel);
        runtime.members.clear();
        runtime.split_members = 0;
        runtime.me_op = false;
        self.pending_joins.remove(&channel.to_ascii_lowercase());
        let _ = Self::policy(doc, channel);
        Vec::new()
    }

    /// Fleet ops (add-channel-engine): channels present in the
    /// replica but not yet joined — the driver joins them one per
    /// tick with jitter (slowjoin: ≥10s spacing, ±25%). Already
    /// pending channels are not re-emitted until our own JOIN lands
    /// (or the policy vanishes).
    pub fn join_missing(&mut self, doc: &StateDocument) -> Vec<String> {
        let mut missing = Vec::new();
        for key in doc.channels.keys() {
            if self.channels.contains_key(key) || self.pending_joins.contains(key) {
                continue;
            }
            // Only channels with a policy (a bare state row for
            // another network's channel still joins — the replica is
            // network-scoped by the hub's full sync).
            self.pending_joins.insert(key.clone());
            missing.push(key.clone());
        }
        missing
    }

    /// Slowpart side: channels we are in whose policy vanished
    /// (-chan propagation) — one PART per call; the driver paces.
    pub fn part_orphaned(&mut self, doc: &StateDocument) -> Option<Action> {
        let key = self
            .channels
            .keys()
            .find(|key| Self::policy(doc, key).is_none())?
            .clone();
        let channel = self
            .channels
            .get(&key)
            .map(|runtime| runtime.key.clone())
            .unwrap_or_else(|| key.clone());
        self.pending_joins.remove(&key);
        self.channels.remove(&key);
        Some(Action::Send {
            dest: "MODE_NEXT",
            line: format!("PART {channel} :channel removed"),
        })
    }

    /// Withdraw a pending slowjoin whose policy vanished before we
    /// joined it (a fast +chan/-chan flapped).
    pub fn retract_missing(&mut self, doc: &StateDocument) {
        self.pending_joins
            .retain(|key| Self::policy(doc, key).is_some());
    }

    /// Display names of the channels we manage (fleet cycle/down).
    pub fn channel_names(&self) -> Vec<String> {
        self.channels.values().map(|r| r.key.clone()).collect()
    }

    /// The massop half of the take sequence (add-channel-engine):
    /// while a channel is held closed and we are op, op the fleet's
    /// bots present without op (batched 3 per line) — the deop half
    /// is [`Self::take_sweep`].
    fn massop_sweep(&mut self, channel: &str, policy: &Channel) -> Vec<Action> {
        let mut actions = Vec::new();
        if policy.chanflags & ChanFlags::CLOSED == 0 {
            return actions;
        }
        let net_bots = self.net_bots.clone();
        let unopped: Vec<String> = {
            let runtime = self.runtime(channel);
            if !runtime.me_op {
                return actions;
            }
            runtime
                .members
                .iter()
                .filter(|(nick, member)| {
                    !member.opped
                        && (net_bots.is_empty()
                            || net_bots.iter().any(|bot| bot.eq_ignore_ascii_case(nick)))
                })
                .map(|(nick, _)| nick.clone())
                .collect()
        };
        for batch in unopped.chunks(3) {
            let nicks = batch.join(" ");
            let flags = "o".repeat(batch.len());
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("MODE {channel} +{flags} {nicks}"),
            });
        }
        actions
    }

    /// Someone JOINed.
    pub fn on_join(
        &mut self,
        channel: &str,
        nick: &str,
        user: &str,
        host: &str,
        doc: &StateDocument,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some(policy) = Self::policy(doc, channel) else {
            return actions;
        };
        let is_bot_op = false; // membership flags come from WHOX/354
        let member = {
            let runtime = self.runtime(channel);
            runtime.members.insert(
                nick.to_string(),
                Member {
                    user: user.to_string(),
                    host: host.to_string(),
                    ..Default::default()
                },
            );
            runtime.members.get(nick).cloned().unwrap_or_default()
        };
        let userhost = member.userhost(nick);
        // RBL lookup on join (opt-in per channel): unknown users from
        // plain-IP hosts get the reverse-IP walk; known users are
        // exempt. The driver owns the DNS + timed-ban runtime.
        let rbl_minutes = policy
            .settings
            .get("rbl-bantime")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(60);
        if policy
            .settings
            .get("rbl")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0)
            != 0
            && rbl_minutes > 0
            && Self::user_by_userhost(doc, &userhost).is_none()
        {
            let zones: Vec<String> = policy
                .settings
                .get("rbl-zones")
                .map(|list| {
                    list.split(',')
                        .map(str::trim)
                        .filter(|zone| !zone.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .filter(|zones: &Vec<String>| !zones.is_empty())
                .unwrap_or_else(|| vec!["dnsbl.dronebl.org".to_string()]);
            actions.push(Action::Rbl {
                channel: channel.to_string(),
                nick: nick.to_string(),
                host: host.to_string(),
                zones,
                minutes: rbl_minutes,
            });
        }
        // Closed-channel enforcement.
        if policy.chanflags & ChanFlags::CLOSED != 0
            && !Self::has_channel_access(doc, &userhost, channel)
        {
            actions.extend(self.closed_response(channel, nick, policy, now));
        }
        // Enforce bans against the joiner (enforcebans).
        if policy.chanflags & ChanFlags::ENFORCEBANS != 0
            && Self::matches_mask(&policy.masks, MaskKind::Ban, &userhost)
            && !Self::matches_mask(&policy.masks, MaskKind::Exempt, &userhost)
        {
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("KICK {channel} {nick} :banned"),
            });
        }
        // Flood: join classes.
        {
            let runtime = self.runtime(channel);
            let join_spec = flood_setting(&policy.settings, "flood-join");
            if let Some(verdict) = runtime
                .flood
                .record_user(nick, UserClass::Join, join_spec, now)
            {
                actions.push(Action::Log(format!("join flood: {nick} {verdict:?}")));
            }
            let mjoin = flood_setting(&policy.settings, "flood-mjoin");
            if runtime
                .flood
                .record_mass(MassClass::Mjoin, mjoin, now)
                .is_some()
            {
                let lock = policy
                    .settings
                    .get("flood-lock-time")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(120);
                runtime
                    .flood
                    .lock_down(now, std::time::Duration::from_secs(lock));
                actions.push(Action::Send {
                    dest: "MODE_NEXT",
                    line: format!("MODE {channel} +im"),
                });
                actions.push(Action::Log(format!(
                    "{channel}: mass join flood → +im lockdown"
                )));
            }
        }
        // Voice/autoop policy (roles arrive with later changes; the
        // +voice blanket voices everyone except +q).
        if policy.chanflags & ChanFlags::VOICE != 0 {
            let record = Self::user_by_userhost(doc, &userhost);
            let quiet = record
                .as_ref()
                .map(|r| r.flags & egregore_store::doc::Flags::QUIET != 0)
                .unwrap_or(false);
            if !quiet && is_bot_op {
                actions.push(Action::Send {
                    dest: "MODE",
                    line: format!("MODE {channel} +v {nick}"),
                });
            }
        }
        // Auto-limiter membership effect.
        self.recompute_limit(channel, doc);
        actions
    }

    /// Someone PARTed or QUIT (quit carries a reason for split
    /// detection).
    pub fn on_part_or_quit(
        &mut self,
        channel: &str,
        nick: &str,
        quit_reason: Option<&str>,
        doc: &StateDocument,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let split = quit_reason.map(is_netsplit).unwrap_or(false);
        let runtime = self.runtime(channel);
        if split {
            // Retain the member for wait-split.
            if let Some(member) = runtime.members.get_mut(nick) {
                member.split_since = Some(now);
                runtime.split_members = runtime.split_members.saturating_add(1);
            }
        } else {
            runtime.members.remove(nick);
            runtime.flood.forget(nick);
        }
        let _ = Self::policy(doc, channel);
        // Lonely-channel cycling: only us left for real.
        let alive = runtime
            .members
            .values()
            .filter(|m| m.split_since.is_none())
            .count();
        if let Some(policy) = Self::policy(doc, channel) {
            if alive <= 1
                && runtime.split_members > 0
                && policy.chanflags & ChanFlags::CYCLE != 0
                && !channel.starts_with('+')
            {
                actions.push(Action::Log(format!(
                    "{channel}: cycling to regain ops (split-stranded)"
                )));
                actions.push(Action::Send {
                    dest: "SERVER",
                    line: format!("PART {channel} :cycle"),
                });
            }
        }
        self.recompute_limit(channel, doc);
        actions
    }

    /// A member changed nick.
    pub fn on_nick_change(
        &mut self,
        channel: &str,
        old_nick: &str,
        new_nick: &str,
        _doc: &StateDocument,
    ) -> Vec<Action> {
        let runtime = self.runtime(channel);
        if let Some(member) = runtime.members.remove(old_nick) {
            runtime.members.insert(new_nick.to_string(), member);
        }
        Vec::new()
    }

    // -----------------------------------------------------------------
    // Mode enforcement
    // -----------------------------------------------------------------

    /// A MODE line arrived. `source` is the origin nick (empty =
    /// server). Handles +o enforcement (bitch/botbitch, +d deop),
    /// +v bookkeeping (voicebitch, EVOICE), +b additions (sticky,
    /// dynamicbans), banlist inventory.
    pub fn on_mode(
        &mut self,
        channel: &str,
        source: &str,
        args: &[String],
        doc: &StateDocument,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some(policy) = Self::policy(doc, channel) else {
            return actions;
        };
        // MODE <target> <modestring> [args…]
        let Some(modestring) = args.get(1) else {
            return actions;
        };
        // Op cookies: `+o… nicks… -b <cookie>` in one line. +fastop
        // channels skip the check entirely.
        if policy.chanflags & ChanFlags::FASTOP == 0 {
            actions.extend(self.check_op_cookie(channel, source, modestring, args, now));
        }
        // Mass-deop/mass-op takeover detection (≥3 within 10s).
        actions.extend(self.check_mass_events(channel, source, modestring, args, policy, now));
        // Netfight accounting: +o/-o/+b/-b/+e/-e/+I/-I affecting
        // non-bots increment the per-channel fight counter (wraith
        // `chan->channel.fighting`).
        actions.extend(self.count_fights(channel, modestring, args, doc));
        // Desync: a mode change from someone who is not opped (and
        // not the server) means a desync or a fake op — kick the
        // source unless the channel runs +nodesynch (services
        // desync avoidance).
        if !source.is_empty() && policy.chanflags & ChanFlags::NODESYNCH == 0 {
            let source_is_unopped_member = {
                let runtime = self.runtime(channel);
                runtime
                    .members
                    .get(source)
                    .map(|m| !m.opped)
                    .unwrap_or(false)
            };
            if source_is_unopped_member {
                actions.push(Action::Send {
                    dest: "MODE_NEXT",
                    line: format!("KICK {channel} {source} :desync"),
                });
                actions.push(Action::Log(format!(
                    "{channel}: mode change from non-op `{source}` — desync kick"
                )));
            }
        }
        let params: Vec<&str> = args.iter().skip(2).map(String::as_str).collect();
        let mut param_idx = 0usize;
        let mut adding = true;
        for mode_char in modestring.chars() {
            match mode_char {
                '+' => adding = true,
                '-' => adding = false,
                'o' => {
                    let Some(target) = params.get(param_idx).copied() else {
                        break;
                    };
                    param_idx = param_idx.saturating_add(1);
                    actions.extend(
                        self.on_op_change(channel, source, target, adding, policy, doc, now),
                    );
                }
                'v' => {
                    let Some(target) = params.get(param_idx).copied() else {
                        break;
                    };
                    param_idx = param_idx.saturating_add(1);
                    let runtime = self.runtime(channel);
                    if let Some(member) = runtime.members.get_mut(target) {
                        member.voiced = adding;
                    }
                }
                'b' => {
                    let Some(ban_mask) = params.get(param_idx).copied() else {
                        // A bare `MODE #chan b` query — inventory,
                        // handled via 367 numerics by the driver.
                        break;
                    };
                    param_idx = param_idx.saturating_add(1);
                    if adding {
                        // Inventory the live channel ban.
                        let runtime = self.runtime(channel);
                        if !runtime
                            .live_bans
                            .iter()
                            .any(|m| m.eq_ignore_ascii_case(ban_mask))
                        {
                            runtime.live_bans.push(ban_mask.to_string());
                        }
                        // Enforcebans: kick current members matching
                        // the new ban (unless exempt).
                        if policy.chanflags & ChanFlags::ENFORCEBANS != 0 {
                            actions.extend(self.enforce_new_ban(channel, ban_mask, policy));
                        }
                    } else {
                        // Sticky masks are re-added on removal.
                        let sticky = policy.masks.iter().any(|m| {
                            m.kind == MaskKind::Ban
                                && m.sticky
                                && m.pattern.eq_ignore_ascii_case(ban_mask)
                        });
                        if sticky {
                            actions.push(Action::Send {
                                dest: "MODE_NEXT",
                                line: format!("MODE {channel} +b {ban_mask}"),
                            });
                            actions.push(Action::Log(format!(
                                "{channel}: sticky mask {ban_mask} re-added"
                            )));
                        } else if policy.chanflags & ChanFlags::USERBANS == 0 && !source.is_empty()
                        {
                            // -userbans: users may not remove bans
                            // either — restore it.
                            actions.push(Action::Send {
                                dest: "MODE_NEXT",
                                line: format!("MODE {channel} +b {ban_mask}"),
                            });
                        }
                        let runtime = self.runtime(channel);
                        runtime
                            .live_bans
                            .retain(|m| !m.eq_ignore_ascii_case(ban_mask));
                    }
                }
                'i' | 'm' | 'n' | 't' | 'p' | 's' => {
                    // Protected-mode restoration (chanmode): the
                    // settings list modes we must keep set/cleared.
                    if let Some(conflict) =
                        protected_mode_conflict(&policy.settings, mode_char, adding)
                    {
                        actions.push(Action::Send {
                            dest: "MODE_NEXT",
                            line: format!("MODE {channel} {conflict}"),
                        });
                    }
                }
                'l' if adding => {
                    param_idx = param_idx.saturating_add(1);
                }
                'k' if adding => {
                    param_idx = param_idx.saturating_add(1);
                }
                'e' | 'I' => {
                    // +e/+I and -e/-I all carry mask params.
                    param_idx = param_idx.saturating_add(1);
                }
                _ => {}
            }
        }
        actions
    }

    /// A +o/-o event: bitch/botbitch enforcement and +d deops
    /// (wraith `got_op` randomization).
    #[allow(clippy::too_many_arguments)]
    fn on_op_change(
        &mut self,
        channel: &str,
        source: &str,
        target: &str,
        adding: bool,
        policy: &Channel,
        doc: &StateDocument,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        if target.eq_ignore_ascii_case(&self.my_nick) {
            self.runtime(channel).me_op = adding;
            if adding {
                // Just opped: recheck the whole channel (enforce
                // bitch against everyone).
                actions.extend(self.bitch_sweep(channel, policy, doc));
                // +take: mass-deop the channel (shuffled interleaved
                // mode lines), then closed+bitch hold (the flags'
                // interlock already set them).
                if policy.chanflags & ChanFlags::TAKE != 0 {
                    actions.extend(self.take_sweep(channel, policy, doc));
                }
            } else if !source.is_empty() && !source.eq_ignore_ascii_case(&self.my_nick) {
                // Deopped by someone: regain and apply the revenge
                // policy (default react).
                actions.push(Action::Send {
                    dest: "MODE_NEXT",
                    line: format!("MODE {channel} +o {target}"),
                });
                let revenge = policy
                    .settings
                    .get("revenge")
                    .map(String::as_str)
                    .unwrap_or("react");
                match revenge {
                    "ignore" => {}
                    "deop" => actions.push(Action::Send {
                        dest: "MODE_NEXT",
                        line: format!("MODE {channel} -o {source}"),
                    }),
                    // kick / delete / react: kick the offender.
                    _ => actions.push(Action::Send {
                        dest: "MODE_NEXT",
                        line: format!("KICK {channel} {source} :revenge"),
                    }),
                }
                actions.push(Action::Log(format!(
                    "{channel}: deopped by {source} — revenge={revenge}"
                )));
                // Ask the net for ops (rate-limited `gi o`): another
                // opped bot verifies our view and re-ops us with a
                // cookie.
                if let Some(request) = self.request_ops(channel, now) {
                    actions.push(request);
                }
            }
            return actions;
        }
        {
            let runtime = self.runtime(channel);
            if let Some(member) = runtime.members.get_mut(target) {
                member.opped = adding;
            }
        }
        if !adding {
            return actions;
        }
        let Some(member) = self.runtime(channel).members.get(target).cloned() else {
            return actions;
        };
        let userhost = member.userhost(target);
        let Some(record) = Self::user_by_userhost(doc, &userhost) else {
            // Unknown non-bot user opped on a bitch channel.
            if policy.chanflags & (ChanFlags::BITCH | ChanFlags::BOTBITCH) != 0 {
                actions.push(self.bitch_response(channel, source, target));
            }
            return actions;
        };
        // +d users are always deopped.
        if record.flags & egregore_store::doc::Flags::DEOP != 0 {
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("MODE {channel} -o {target}"),
            });
            return actions;
        }
        let has_op_access = Self::has_channel_access(doc, &userhost, channel);
        let is_bot = record.bot;
        let bitch = policy.chanflags & ChanFlags::BITCH != 0;
        let botbitch = policy.chanflags & ChanFlags::BOTBITCH != 0;
        // Manual-op discipline on +protect (strict) channels: the
        // manual-op rules apply to everyone with no exemptions —
        // including owners — except fleet bots (wraith manop /
        // no-exemption rule). A warned deop instead of the randomized
        // bitch response. Ops from non-members (services, the
        // server) are left alone.
        let manual = {
            let runtime = self.runtime(channel);
            !source.is_empty() && runtime.members.contains_key(source)
        };
        let strict = policy.chanflags & ChanFlags::PROTECT != 0;
        if strict && manual && !is_bot {
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("MODE {channel} -o {target}"),
            });
            let warn = policy
                .settings
                .get("manop-warn")
                .map(|v| v != "0")
                .unwrap_or(true);
            if warn {
                actions.push(Action::Send {
                    dest: "SERVER",
                    line: format!("NOTICE {target} :manual ops are not permitted on {channel}"),
                });
            }
            actions.push(Action::Log(format!(
                "{channel}: manual op of {target} by {source} — strict channel, \
                 deopped (no exemptions)"
            )));
            return actions;
        }
        let deoppable = !has_op_access || (botbitch && !is_bot);
        if (bitch && !has_op_access) || (botbitch && !is_bot) || deoppable {
            actions.push(self.bitch_response(channel, source, target));
        }
        actions
    }

    /// The randomized bitch method (wraith `randint(10)`: 5 = deop
    /// the opper, 6 = kick the oppee, 7 = kick the opper, otherwise
    /// deop the oppee).
    fn bitch_response(&mut self, channel: &str, source: &str, target: &str) -> Action {
        match self.rng.below(10) {
            5 if !source.is_empty() && !source.eq_ignore_ascii_case(&self.my_nick) => {
                Action::Send {
                    dest: "MODE_NEXT",
                    line: format!("MODE {channel} -o {source}"),
                }
            }
            6 => Action::Send {
                dest: "MODE_NEXT",
                line: format!("KICK {channel} {target} :bitchopped"),
            },
            7 if !source.is_empty() && !source.eq_ignore_ascii_case(&self.my_nick) => {
                Action::Send {
                    dest: "MODE_NEXT",
                    line: format!("KICK {channel} {source} :bitchop"),
                }
            }
            _ => Action::Send {
                dest: "MODE_NEXT",
                line: format!("MODE {channel} -o {target}"),
            },
        }
    }

    /// Enforce bitch against every currently-opped member (after we
    /// gain ops).
    fn bitch_sweep(&mut self, channel: &str, policy: &Channel, doc: &StateDocument) -> Vec<Action> {
        let mut actions = Vec::new();
        if policy.chanflags & (ChanFlags::BITCH | ChanFlags::BOTBITCH) == 0 {
            return actions;
        }
        let opped: Vec<(String, String)> = {
            let runtime = self.runtime(channel);
            runtime
                .members
                .iter()
                .filter(|(_, m)| m.opped)
                .map(|(nick, m)| (nick.clone(), m.userhost(nick)))
                .collect()
        };
        for (nick, userhost) in opped {
            if nick.eq_ignore_ascii_case(&self.my_nick) {
                continue;
            }
            let has_access = Self::has_channel_access(doc, &userhost, channel);
            let is_bot = Self::user_by_userhost(doc, &userhost)
                .map(|r| r.bot)
                .unwrap_or(false);
            let botbitch = policy.chanflags & ChanFlags::BOTBITCH != 0;
            if !has_access || (botbitch && !is_bot) {
                actions.push(Action::Send {
                    dest: "MODE_NEXT",
                    line: format!("MODE {channel} -o {nick}"),
                });
            }
        }
        actions
    }

    /// Kick everyone matching a newly-set ban (enforcebans), except
    /// exempted members and ourselves.
    fn enforce_new_ban(&mut self, channel: &str, ban_mask: &str, _policy: &Channel) -> Vec<Action> {
        let mut actions = Vec::new();
        let my_nick = self.my_nick.clone();
        let runtime = self.runtime(channel);
        let victims: Vec<String> = runtime
            .members
            .iter()
            .filter(|(nick, member)| {
                !nick.eq_ignore_ascii_case(&my_nick)
                    && mask::wild_match(ban_mask, &member.userhost(nick))
            })
            .map(|(nick, _)| nick.clone())
            .collect();
        for victim in victims {
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("KICK {channel} {victim} :banned"),
            });
        }
        actions
    }

    // -----------------------------------------------------------------
    // Messages (flood + offenses)
    // -----------------------------------------------------------------

    /// A PRIVMSG/NOTICE to the channel.
    pub fn on_message(
        &mut self,
        channel: &str,
        nick: &str,
        notice: bool,
        text: &str,
        doc: &StateDocument,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some(policy) = Self::policy(doc, channel) else {
            return actions;
        };
        let member = self
            .runtime(channel)
            .members
            .get(nick)
            .cloned()
            .unwrap_or_default();
        let userhost = member.userhost(nick);
        // Exemptions.
        if Self::flood_exempt(doc, &userhost, policy, channel) {
            return actions;
        }
        let class = if notice {
            UserClass::Notice
        } else {
            UserClass::Pub
        };
        // wraith tracks pub and notice under the same flood-chan
        // threshold.
        let key = "flood-chan";
        let runtime = self.runtime(channel);
        let spec: FloodSpec = flood_setting(&policy.settings, key);
        let mut tripped = runtime.flood.record_user(nick, class, spec, now).is_some();
        // Bytes class.
        let bytes_spec = flood_setting(&policy.settings, "flood-bytes");
        let byte_limit = policy
            .settings
            .get("flood-mbytes")
            .and_then(|v| v.split(':').next().and_then(|n| n.parse::<u64>().ok()))
            .unwrap_or(0);
        if let Some(verdict) = runtime.flood.record_bytes(
            nick,
            UserClass::Bytes,
            bytes_spec,
            text.len() as u64,
            byte_limit,
            now,
        ) {
            tripped = true;
            let _ = verdict;
        }
        // CTCP (\x01-wrapped).
        if text.starts_with('\x01') {
            let ctcp = flood_setting(&policy.settings, "flood-ctcp");
            if runtime
                .flood
                .record_user(nick, UserClass::Ctcp, ctcp, now)
                .is_some()
            {
                tripped = true;
            }
        }
        // Caps / color offenses.
        let caps_limit = policy
            .settings
            .get("caps-limit")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let color_limit = policy
            .settings
            .get("color-limit")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        if caps_offense(text, caps_limit) || color_offense(text, color_limit) {
            tripped = true;
        }
        if tripped {
            actions.extend(self.punish_flooder(channel, nick, &userhost, policy));
        }
        actions
    }

    /// Punishment for a tripped flood (wraith `punish_flooder`):
    /// +floodban quickbans per ban-type; voice+moderate devoices;
    /// otherwise a kick.
    fn punish_flooder(
        &mut self,
        channel: &str,
        nick: &str,
        userhost: &str,
        policy: &Channel,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        if policy.chanflags & ChanFlags::FLOODBAN != 0 {
            let ban_type = policy
                .settings
                .get("ban-type")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(3);
            let ban_mask = crate::bantype::mask_address(userhost, ban_type);
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("MODE {channel} +b {ban_mask}"),
            });
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("KICK {channel} {nick} :channel flood"),
            });
            return actions;
        }
        if policy.chanflags & ChanFlags::VOICE != 0
            && policy
                .settings
                .get("voice-moderate")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(1)
                == 1
        {
            // Devoice and remember (EVOICE).
            if let Some(member) = self.runtime(channel).members.get_mut(nick) {
                member.evoice = true;
            }
            actions.push(Action::Send {
                dest: "MODE",
                line: format!("MODE {channel} -v {nick}"),
            });
            return actions;
        }
        actions.push(Action::Send {
            dest: "MODE_NEXT",
            line: format!("KICK {channel} {nick} :flood"),
        });
        actions
    }

    // -----------------------------------------------------------------
    // Closed channels
    // -----------------------------------------------------------------

    fn closed_response(
        &mut self,
        channel: &str,
        nick: &str,
        policy: &Channel,
        _now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let ban = policy
            .settings
            .get("closed-ban")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0)
            != 0;
        let invite = policy
            .settings
            .get("closed-invite")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(1)
            != 0;
        let private = policy
            .settings
            .get("closed-private")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0)
            != 0;
        // Variant enforcement (wraith enforce_closed): while closed,
        // hold +i under closed-invite and +p under closed-private.
        let mut modes = String::new();
        if invite {
            modes.push('i');
        }
        if private {
            modes.push('p');
        }
        if !modes.is_empty() {
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("MODE {channel} +{modes}"),
            });
        }
        if ban {
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("MODE {channel} +b {nick}!*@*"),
            });
        }
        actions.push(Action::Send {
            dest: "MODE_NEXT",
            line: format!("KICK {channel} {nick} :channel is closed"),
        });
        actions
    }

    // -----------------------------------------------------------------
    // Sweeps
    // -----------------------------------------------------------------

    /// The periodic sweep: expire masks (dynamicbans), purge
    /// split-retained members past wait-split, expire lockdowns,
    /// rebalance roles (10s cadence), and retry op requests on
    /// unopped channels we should be managing.
    pub fn sweep(&mut self, doc: &StateDocument, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        let wait_split = std::time::Duration::from_secs(1000);
        // Role rebalance cadence (membership changes rebalance
        // immediately in set_net_bots; this catches drift).
        let due = match self.last_rebalance {
            None => true,
            Some(last) => {
                now.saturating_duration_since(last) >= crate::coordination::REBALANCE_INTERVAL
            }
        };
        if due {
            let bots = if self.net_bots.is_empty() {
                vec![self.my_nick.clone()]
            } else {
                self.net_bots.clone()
            };
            self.roles.rebalance(&bots);
            self.last_rebalance = Some(now);
        }
        let keys: Vec<String> = self.channels.keys().cloned().collect();
        for key in keys {
            let Some(policy) = Self::policy(doc, &key) else {
                continue;
            };
            // +take sweep (massop half): op the fleet while closed —
            // the deop half runs on takeover detection.
            actions.extend(self.massop_sweep(&key, policy));
            // Netfight window (once per minute, wraith
            // check_netfight): past the threshold on a +protect
            // channel, do_protect locks down via the hub deflag
            // route (+bitch +botbitch [+backup] in shared state).
            if let Some(entry) = self.fights.get_mut(&key) {
                if now.saturating_duration_since(entry.1) >= Duration::from_secs(60) {
                    let threshold = policy
                        .settings
                        .get("fight-threshold")
                        .and_then(|v| v.parse::<u32>().ok())
                        .unwrap_or(0);
                    let protect = policy.chanflags & ChanFlags::PROTECT != 0;
                    let bitch = policy.chanflags & ChanFlags::BITCH != 0;
                    if protect && threshold > 0 && entry.0 > threshold && !bitch {
                        actions.push(Action::Log(format!(
                            "{}: NETFIGHT — {} fight events in the last minute \
                             (threshold {threshold}); requesting lockdown",
                            key, entry.0
                        )));
                        actions.push(Action::Coord(crate::coordination::CoordEvent::Deflag {
                            channel: key.clone(),
                            policy: "fight".to_string(),
                        }));
                    }
                    entry.0 = 0;
                    entry.1 = now;
                }
            }
            if let Some(runtime) = self.channels.get_mut(&key) {
                // Split purge past wait-split.
                let expired: Vec<String> = runtime
                    .members
                    .iter()
                    .filter(|(_, m)| {
                        m.split_since
                            .map(|since| now.saturating_duration_since(since) > wait_split)
                            .unwrap_or(false)
                    })
                    .map(|(nick, _)| nick.clone())
                    .collect();
                for nick in expired {
                    runtime.members.remove(&nick);
                    runtime.split_members = runtime.split_members.saturating_sub(1);
                }
            }
            // Op-request retry: an active, managed channel where we
            // lost ops asks the net (rate- and lag-gated).
            let needs_ops = self
                .channels
                .get(&key)
                .map(|runtime| runtime.active && !runtime.me_op && !runtime.members.is_empty())
                .unwrap_or(false);
            if needs_ops {
                if let Some(channel_name) = self.channels.get(&key).map(|r| r.key.clone()) {
                    if let Some(request) = self.request_ops(&channel_name, now) {
                        actions.push(request);
                    }
                }
            }
        }
        actions
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

    /// Our anti-hijack view of a channel for `gi o`: the network, the
    /// non-split member count, and a random non-split member's
    /// nick!user@host (the shared probe).
    fn channel_view(&mut self, channel: &str) -> Option<crate::coordination::ChannelView> {
        let runtime = self.runtime(channel);
        let candidates: Vec<String> = runtime
            .members
            .iter()
            .filter(|(_, member)| member.split_since.is_none())
            .map(|(nick, member)| member.userhost(nick))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let pick = self
            .rng
            .below(u32::try_from(candidates.len()).unwrap_or(u32::MAX));
        let probe = candidates.get(pick as usize).cloned().unwrap_or_default();
        Some(crate::coordination::ChannelView {
            network: self.network.clone().unwrap_or_default(),
            members: u32::try_from(candidates.len()).unwrap_or(0),
            probe,
        })
    }

    /// Ask the net for ops on `channel` — rate-limited by the
    /// `op-requests` gate (wraith 2 per 5s) and lag-suppressed.
    fn request_ops(&mut self, channel: &str, now: Instant) -> Option<Action> {
        if crate::coordination::lag_suppressed(self.lag_secs, crate::coordination::LAG_THRESHOLD) {
            return None;
        }
        let key = channel.to_ascii_lowercase();
        let gate = self.op_gates.entry(key).or_insert_with(|| {
            crate::coordination::OpRequestGate::new(
                crate::coordination::OP_REQUESTS_MAX,
                crate::coordination::OP_REQUESTS_WINDOW,
            )
        });
        if !gate.allow(now) {
            return None;
        }
        let view = self.channel_view(channel)?;
        Some(Action::Coord(crate::coordination::CoordEvent::OpRequest {
            channel: channel.to_string(),
            view,
        }))
    }

    fn recompute_limit(&mut self, channel: &str, doc: &StateDocument) {
        let Some(policy) = Self::policy(doc, channel) else {
            return;
        };
        let raise = policy
            .settings
            .get("limit")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(20);
        let config = LimiterConfig {
            raise,
            split_wait_secs: 1000,
        };
        let runtime = self.runtime(channel);
        let members = u32::try_from(runtime.members.len()).unwrap_or(u32::MAX);
        runtime.limiter.set_split(runtime.split_members);
        if let Some(limit) = runtime.limiter.recompute(members, &config) {
            // Stored for the driver: the Action surface stays
            // line-oriented; the limiter result is exposed via the
            // runtime.
            let _ = limit;
        }
    }

    /// Whether any mask of `kind` matches the userhost.
    fn matches_mask(masks: &[Mask], kind: MaskKind, userhost: &str) -> bool {
        masks
            .iter()
            .any(|m| m.kind == kind && mask::wild_match(&m.pattern, userhost))
    }

    /// The user record matching a userhost (best mask), if any.
    fn user_by_userhost(doc: &StateDocument, userhost: &str) -> Option<UserRecord> {
        doc.users
            .values()
            .find(|record| {
                record
                    .hostmasks
                    .iter()
                    .any(|pattern| mask::wild_match(pattern, userhost))
            })
            .cloned()
    }

    /// Whether a bare nick belongs to a bot user record (KILL
    /// victims arrive as nicks, not userhosts).
    fn is_bot_nick(doc: &StateDocument, nick: &str) -> bool {
        doc.users
            .values()
            .any(|record| record.bot && record.nicks.iter().any(|n| n.eq_ignore_ascii_case(nick)))
    }

    /// Channel-op access (per-channel +o or global master+).
    fn has_channel_access(doc: &StateDocument, userhost: &str, channel: &str) -> bool {
        let Some(record) = Self::user_by_userhost(doc, userhost) else {
            return false;
        };
        if record.flags
            & (egregore_store::doc::Flags::ADMIN
                | egregore_store::doc::Flags::OWNER
                | egregore_store::doc::Flags::MASTER
                | egregore_store::doc::Flags::OP)
            != 0
        {
            return true;
        }
        doc.channels
            .get(&StateDocument::channel_key(channel))
            .and_then(|c| c.chan_users.get(&record.handle))
            .map(|m| m.flags & egregore_store::doc::Flags::OP != 0)
            .unwrap_or(false)
    }

    /// The wraith flood-exemption order: bots always; masters for
    /// the deop/kick classes (handled by callers); `+x`/flood-exempt
    /// level per channel setting.
    fn flood_exempt(doc: &StateDocument, userhost: &str, policy: &Channel, channel: &str) -> bool {
        let Some(record) = Self::user_by_userhost(doc, userhost) else {
            return false;
        };
        if record.bot || record.flags & egregore_store::doc::Flags::NOFLOOD != 0 {
            return true;
        }
        let level = policy
            .settings
            .get("flood-exempt")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        match level {
            // Op
            1 => Self::has_channel_access(doc, userhost, channel),
            // Voice
            2 => {
                Self::has_channel_access(doc, userhost, channel)
                    || doc
                        .channels
                        .get(&StateDocument::channel_key(channel))
                        .and_then(|c| c.chan_users.get(&record.handle))
                        .map(|m| m.flags & egregore_store::doc::Flags::VOICE != 0)
                        .unwrap_or(false)
            }
            _ => false,
        }
    }
}

impl Engine {
    /// A KICK: flood-kick tracking (kick the kicker) and revenge for
    /// kicks against our own nick (deflag policies).
    pub fn on_kick(
        &mut self,
        channel: &str,
        kicker: &str,
        victim: &str,
        reason: &str,
        doc: &StateDocument,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some(policy) = Self::policy(doc, channel) else {
            return actions;
        };
        let victim_was_member = {
            let runtime = self.runtime(channel);
            runtime.members.remove(victim);
            !victim.is_empty()
        };
        let _ = victim_was_member;
        // Netfight accounting: a kicked non-bot is a fight event.
        self.note_kick_fight(channel, victim, doc);
        // Our own nick got kicked: rejoin and note the reason.
        if victim.eq_ignore_ascii_case(&self.my_nick) {
            actions.push(Action::Send {
                dest: "SERVER",
                line: format!("JOIN {channel}"),
            });
            actions.push(Action::Log(format!(
                "{channel}: kicked by {kicker} ({reason}) — rejoining"
            )));
            return actions;
        }
        // flood-kick: the kicker trips after N kicks.
        let runtime = self.runtime(channel);
        let spec = flood_setting(&policy.settings, "flood-kick");
        if !kicker.is_empty()
            && runtime
                .flood
                .record_user(kicker, crate::flood::UserClass::Kick, spec, now)
                .is_some()
        {
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("KICK {channel} {kicker} :kickflood"),
            });
        }
        actions
    }

    /// KNOCK (710): invite eligible users per the channel's knock
    /// policy (op/voice/user/none access on the knocker's record).
    pub fn on_knock(&mut self, channel: &str, userhost: &str, doc: &StateDocument) -> Vec<Action> {
        let mut actions = Vec::new();
        let Some(policy) = Self::policy(doc, channel) else {
            return actions;
        };
        let level = policy
            .settings
            .get("knock")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0);
        let invite = match level {
            // None
            0 => false,
            // Op / Voice / User: channel-access tiers.
            1..=3 => Self::has_channel_access(doc, userhost, channel),
            _ => false,
        };
        if invite {
            let nick = userhost.split('!').next().unwrap_or_default();
            if !nick.is_empty() {
                actions.push(Action::Send {
                    dest: "HELP",
                    line: format!("INVITE {nick} {channel}"),
                });
            }
        }
        actions
    }
}

impl Engine {
    /// Op-cookie validation on `+o … -b <cookie>` lines. Failure
    /// paths (wraith): probabilistic kick of the opped client,
    /// 1-in-7 kick of the opper, hijack alarm when the cookie ops
    /// the opper itself — each with a distinct log line.
    fn check_op_cookie(
        &mut self,
        channel: &str,
        source: &str,
        modestring: &str,
        args: &[String],
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        // Only lines that add ops and carry a -b param.
        let adding_ops = modestring.contains('+')
            && modestring
                .split(['+', '-'])
                .any(|group| group.contains('o'));
        if !adding_ops {
            return actions;
        }
        // Walk the params: collect the opped nicks and the cookie
        // (the param of the -b group).
        let mut cookie_wire = None;
        let mut opped: Vec<String> = Vec::new();
        let mut params = args.iter().skip(2);
        let mut adding = true;
        for c in modestring.chars() {
            match c {
                '+' => adding = true,
                '-' => adding = false,
                'b' if !adding => {
                    cookie_wire = params.next().cloned();
                }
                'b' if adding => {
                    // +b takes a mask param too.
                    let _ = params.next();
                }
                'o' if adding => {
                    if let Some(target) = params.next() {
                        opped.push(target.clone());
                    }
                }
                'v' | 'k' | 'e' | 'I' | 'l' if adding => {
                    let _ = params.next();
                }
                _ => {}
            }
        }
        let Some(wire) = cookie_wire else {
            // Ops without any cookie at all: not our protocol
            // problem unless we demanded one — treat as nocookie
            // only when a key exists for the channel.
            let key = match self.cookie_key(channel) {
                Some(key) => key,
                None => return actions,
            };
            let _ = key;
            return actions;
        };
        let Some(key) = self.cookie_key(channel) else {
            return actions; // no key: fastop behavior
        };
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last = source
            .split('/')
            .next()
            .and_then(|bot| self.cookie_counters.get(bot).copied());
        let verdict = crate::coordination::verify_cookie(&wire, &key, now_unix, last);
        match verdict {
            crate::coordination::CookieCheck::Ok(cookie) => {
                if let Some(bot) = source.split('/').next() {
                    self.cookie_counters.insert(bot.to_string(), cookie.counter);
                }
            }
            crate::coordination::CookieCheck::BadFormat => {
                actions.push(Action::Log(format!(
                    "{channel}: bad cookie format from {source}"
                )));
                actions.extend(self.cookie_failure(channel, source, &opped, now));
            }
            crate::coordination::CookieCheck::BadMac => {
                actions.push(Action::Log(format!(
                    "{channel}: cookie hash mismatch from {source}"
                )));
                actions.extend(self.cookie_failure(channel, source, &opped, now));
            }
            crate::coordination::CookieCheck::Stale => {
                actions.push(Action::Log(format!(
                    "{channel}: stale cookie (slack exceeded) from {source}"
                )));
                actions.extend(self.cookie_failure(channel, source, &opped, now));
            }
            crate::coordination::CookieCheck::Replayed => {
                actions.push(Action::Log(format!(
                    "{channel}: cookie replay from {source}"
                )));
                actions.extend(self.cookie_failure(channel, source, &opped, now));
            }
        }
        actions
    }

    /// The probabilistic failure response: 1-in-2 kick of the opped
    /// client(s), 1-in-7 kick of the opper, hijack alarm when the
    /// opper opped itself, and a deflag event for the hub.
    fn cookie_failure(
        &mut self,
        channel: &str,
        source: &str,
        opped: &[String],
        now: Instant,
    ) -> Vec<Action> {
        let _ = now;
        let mut actions = Vec::new();
        // Hijack alarm: the source opped itself with a bad cookie.
        let self_opped = opped.iter().any(|nick| nick.eq_ignore_ascii_case(source));
        if self_opped {
            actions.push(Action::Log(format!(
                "{channel}: HIJACK ALARM — {source} opped itself with a bad cookie"
            )));
        }
        // 1-in-2: kick each opped client (never ourselves) — kick
        // role holders only.
        if self.holds_role(crate::coordination::Role::Kick) {
            for nick in opped {
                if nick.eq_ignore_ascii_case(&self.my_nick) || nick.is_empty() {
                    continue;
                }
                if self.rng.below(2) == 0 {
                    actions.push(Action::Send {
                        dest: "MODE_NEXT",
                        line: format!("KICK {channel} {nick} :bad cookie"),
                    });
                }
            }
            // 1-in-7: kick the opper.
            if !source.is_empty() && self.rng.below(7) == 0 {
                actions.push(Action::Send {
                    dest: "MODE_NEXT",
                    line: format!("KICK {channel} {source} :bad cookie"),
                });
            }
        }
        actions.push(Action::Coord(crate::coordination::CoordEvent::Deflag {
            channel: channel.to_string(),
            policy: "cookie".to_string(),
        }));
        actions
    }

    fn cookie_key(&self, channel: &str) -> Option<Vec<u8>> {
        self.cookie_keys.get(&channel.to_ascii_lowercase()).cloned()
    }

    /// Install a per-channel cookie key (hex). Deployed by the hub
    /// via shared state settings; absent channels run fastop-style.
    /// The same key arms the forge side (our outbound cookies).
    pub fn set_cookie_key(&mut self, channel: &str, hex_key: &str) {
        // Hex-decode in pairs; odd tails and non-hex pairs drop.
        let (pairs, _remainder) = hex_key.as_bytes().as_chunks::<2>();
        let bytes: Vec<u8> = pairs
            .iter()
            .filter_map(
                |&[hi, lo]| match ((hi as char).to_digit(16), (lo as char).to_digit(16)) {
                    (Some(hi), Some(lo)) => Some(((hi << 4) | lo) as u8),
                    _ => None,
                },
            )
            .collect();
        if !bytes.is_empty() {
            self.forgers.insert(
                channel.to_ascii_lowercase(),
                crate::coordination::CookieForger::new(&bytes),
            );
            self.cookie_keys.insert(channel.to_ascii_lowercase(), bytes);
        }
    }

    /// Mass deop/op detection: a source crossing ≥3 events gets the
    /// protect response (kick "massdeop"/"massop") plus a deflag
    /// recommendation routed to the hub.
    fn check_mass_events(
        &mut self,
        channel: &str,
        source: &str,
        modestring: &str,
        args: &[String],
        policy: &Channel,
        now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        if source.is_empty() || source.eq_ignore_ascii_case(&self.my_nick) {
            return actions;
        }
        // Classify: deops or ops in this line.
        let mut adding = true;
        let mut deops = 0u32;
        let mut ops = 0u32;
        let mut deopped: Vec<String> = Vec::new();
        let mut opped_victims: Vec<String> = Vec::new();
        let mut params = args.iter().skip(2);
        for c in modestring.chars() {
            match c {
                '+' => adding = true,
                '-' => adding = false,
                'o' => {
                    if let Some(victim) = params.next() {
                        if adding {
                            ops = ops.saturating_add(1);
                            opped_victims.push(victim.clone());
                        } else {
                            deops = deops.saturating_add(1);
                            deopped.push(victim.clone());
                        }
                    }
                }
                'v' | 'b' | 'k' | 'e' | 'I' | 'l' => {
                    let _ = params.next();
                }
                _ => {}
            }
        }
        let key = channel.to_ascii_lowercase();
        let tracker = self.mass.entry(key).or_default();
        let mut crossed = false;
        for victim in deopped.iter().chain(opped_victims.iter()) {
            crossed = tracker.record(source, victim, now) || crossed;
        }
        if !crossed {
            return actions;
        }
        // Protect response: kick the offender and recommend the
        // deflag policy application hub-side. Only kick-role holders
        // perform the kick (division of labor).
        let policy_name = if deops > ops { "mdop" } else { "mop" };
        let deflag = policy
            .settings
            .get(policy_name)
            .cloned()
            .unwrap_or_else(|| "ignore".to_string());
        if self.holds_role(crate::coordination::Role::Kick) {
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!(
                    "KICK {channel} {source} :mass{}",
                    if deops > ops { "deop" } else { "op" }
                ),
            });
        }
        actions.push(Action::Log(format!(
            "{channel}: MASS {policy_name} by {source} — deflag={deflag}"
        )));
        actions.push(Action::Coord(crate::coordination::CoordEvent::Deflag {
            channel: channel.to_string(),
            policy: policy_name.to_string(),
        }));
        // Mass-deop recovery: re-op the deopped fleet bots via
        // coordinated `mr` shares, spread over the opped net bots in
        // the channel (our own share goes straight to MODE_NEXT).
        if policy_name == "mdop" && !self.net_bots.is_empty() {
            let targets: Vec<String> = deopped
                .iter()
                .filter(|nick| self.is_net_bot(nick))
                .cloned()
                .collect();
            if !targets.is_empty() {
                let opped = self.opped_nicks(channel);
                let executors: Vec<String> = self
                    .net_bots
                    .iter()
                    .filter(|bot| opped.iter().any(|n| n.eq_ignore_ascii_case(bot)))
                    .cloned()
                    .collect();
                let shares =
                    crate::coordination::mass_mode_shares(&executors, &targets, 'o', channel, 4);
                let my_nick = self.my_nick.clone();
                for (bot, line) in shares {
                    if bot.eq_ignore_ascii_case(&my_nick) {
                        actions.push(Action::Send {
                            dest: "MODE_NEXT",
                            line,
                        });
                    } else {
                        actions.push(Action::Coord(crate::coordination::CoordEvent::MrShare {
                            to: bot,
                            channel: channel.to_string(),
                            line,
                        }));
                    }
                }
            }
        }
        actions
    }

    /// Netfight accounting (wraith `fighting`): mode changes
    /// (+o/-o/+b/-b/+e/-e/+I/-I) affecting non-bots increment the
    /// per-channel counter; the sweep evaluates the minute window.
    fn count_fights(
        &mut self,
        channel: &str,
        modestring: &str,
        args: &[String],
        doc: &StateDocument,
    ) -> Vec<Action> {
        let mut events = 0u32;
        let mut adding = true;
        let mut params = args.iter().skip(2);
        for c in modestring.chars() {
            match c {
                '+' => adding = true,
                '-' => adding = false,
                'o' | 'b' | 'e' | 'I' | 'v' => {
                    let target = params.next().cloned().unwrap_or_default();
                    let counts_fight = matches!(c, 'o' | 'b' | 'e' | 'I');
                    if counts_fight {
                        let is_bot = self.is_net_bot(&target) || Self::is_bot_nick(doc, &target);
                        if !is_bot && !target.is_empty() {
                            events = events.saturating_add(1);
                        }
                    }
                }
                // +k/+l carry params; -k/-l do not.
                'k' | 'l' if adding => {
                    let _ = params.next();
                }
                _ => {}
            }
        }
        if events > 0 {
            let key = channel.to_ascii_lowercase();
            let entry = self.fights.entry(key).or_insert((0, Instant::now()));
            entry.0 = entry.0.saturating_add(events);
        }
        Vec::new()
    }

    /// One non-bot was kicked: another fight event.
    fn note_kick_fight(&mut self, channel: &str, victim: &str, doc: &StateDocument) {
        let is_bot = self.is_net_bot(victim) || Self::is_bot_nick(doc, victim);
        if !is_bot && !victim.is_empty() {
            let key = channel.to_ascii_lowercase();
            let entry = self.fights.entry(key).or_insert((0, Instant::now()));
            entry.0 = entry.0.saturating_add(1);
        }
    }
}

/// Wraith's netsplit heuristic: the quit reason is exactly two
/// space-separated fragments, each containing a dot, none empty, no
/// dot at a fragment edge.
pub fn is_netsplit(reason: &str) -> bool {
    let mut parts = reason.split(' ');
    let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    for fragment in [a, b] {
        if fragment.is_empty() {
            return false;
        }
        if !fragment.contains('.') {
            return false;
        }
        if fragment.starts_with('.') || fragment.ends_with('.') {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------
// IRC message adapter
// ---------------------------------------------------------------------

impl Engine {
    /// Mutable access to one channel's runtime state (leaf runtime
    /// bookkeeping and tests).
    pub fn runtime_mut(&mut self, channel: &str) -> &mut ChannelRuntime {
        self.runtime(channel)
    }

    /// A WHOX entry: member inventory (fills in members that joined
    /// before us — JOIN tracking alone cannot see them, and `gi`
    /// verification needs accurate member counts).
    pub fn on_who_entry(&mut self, entry: &egregore_irc::who::WhoEntry) {
        let runtime = self.runtime(&entry.channel);
        let member = runtime.members.entry(entry.nick.clone()).or_default();
        member.user = entry.user.clone();
        member.host = entry.host.clone();
        member.opped = entry.flags.contains('@');
    }

    /// End of WHO: the channel finished bringing up.
    pub fn on_who_end(&mut self, channel: &str) {
        self.runtime(channel).active = true;
    }

    /// Feed one parsed IRC line; routes membership/mode/message
    /// events into the engine. Unknown shapes are ignored (never a
    /// panic).
    pub fn on_irc_message(
        &mut self,
        message: &egregore_irc::line::Message,
        doc: &StateDocument,
        now: Instant,
    ) -> Vec<Action> {
        use egregore_irc::line::Prefix;
        let (nick, user, host) = match &message.prefix {
            Some(Prefix::Client { nick, user, host }) => (
                nick.clone(),
                user.clone().unwrap_or_default(),
                host.clone().unwrap_or_default(),
            ),
            _ => (String::new(), String::new(), String::new()),
        };
        let param = |i: usize| message.params.get(i).cloned().unwrap_or_default();
        match message.command.as_str() {
            "JOIN" => {
                let channel = param(0);
                if channel.is_empty() || nick.is_empty() {
                    return Vec::new();
                }
                if nick.eq_ignore_ascii_case(&self.my_nick) {
                    self.on_self_join(&channel, doc)
                } else {
                    self.on_join(&channel, &nick, &user, &host, doc, now)
                }
            }
            "PART" => {
                let channel = param(0);
                if channel.is_empty() || nick.is_empty() {
                    return Vec::new();
                }
                self.on_part_or_quit(&channel, &nick, None, doc, now)
            }
            "QUIT" => {
                let reason = message.trailing().unwrap_or_default().to_string();
                let channels: Vec<String> = self
                    .channels
                    .keys()
                    .filter(|key| {
                        self.channels
                            .get(*key)
                            .map(|runtime| runtime.members.contains_key(&nick))
                            .unwrap_or(false)
                    })
                    .cloned()
                    .collect();
                let mut actions = Vec::new();
                for channel in channels {
                    actions.extend(self.on_part_or_quit(&channel, &nick, Some(&reason), doc, now));
                }
                actions
            }
            "NICK" => {
                let new_nick = param(0);
                let channels: Vec<String> = self
                    .channels
                    .keys()
                    .filter(|key| {
                        self.channels
                            .get(*key)
                            .map(|runtime| runtime.members.contains_key(&nick))
                            .unwrap_or(false)
                    })
                    .cloned()
                    .collect();
                for channel in channels {
                    self.on_nick_change(&channel, &nick, &new_nick, doc);
                }
                Vec::new()
            }
            "KILL" => {
                // :<killer> KILL <victim> :reason — a fleet bot being
                // killed feeds the hub's kill-threshold escalation.
                let victim = param(0);
                if !victim.is_empty()
                    && !victim.eq_ignore_ascii_case(&self.my_nick)
                    && (self.is_net_bot(&victim) || Self::is_bot_nick(doc, &victim))
                {
                    vec![Action::Coord(crate::coordination::CoordEvent::Killed {
                        nick: victim,
                    })]
                } else {
                    Vec::new()
                }
            }
            "MODE" => self.on_mode(&param(0), &nick, &message.params, doc, now),
            "KICK" => self.on_kick(
                &param(0),
                &nick,
                &param(1),
                message.trailing().unwrap_or_default(),
                doc,
                now,
            ),
            "710" => {
                // KNOCK: <me> <channel> <user!user@host>
                self.on_knock(&param(1), &param(2), doc)
            }
            // Lockout numerics: 471 full, 473 invite-only, 475
            // banned, 476 bad key, 478? — request get-in assistance
            // (rate-limited by the op-requests gate).
            "471" | "473" | "475" | "476" => {
                let channel = param(1);
                if Self::policy(doc, &channel).is_none() {
                    return Vec::new();
                }
                let userhost = match &self.my_userhost {
                    Some(userhost) => userhost.clone(),
                    None => self.my_nick.clone(),
                };
                let gate_ok = {
                    let key = channel.to_ascii_lowercase();
                    let gate = self.op_gates.entry(key).or_insert_with(|| {
                        crate::coordination::OpRequestGate::new(
                            crate::coordination::OP_REQUESTS_MAX,
                            crate::coordination::OP_REQUESTS_WINDOW,
                        )
                    });
                    gate.allow(now)
                };
                if gate_ok {
                    vec![
                        Action::Coord(crate::coordination::CoordEvent::GetIn { channel, userhost }),
                        Action::Log("locked out — gi i requested".to_string()),
                    ]
                } else {
                    Vec::new()
                }
            }
            "INVITE" => {
                // <me> <channel>: accept invites to channels we
                // know, with a flood guard (≤3 per 10s).
                let channel = param(1);
                if Self::policy(doc, &channel).is_some() && !nick.is_empty() {
                    if let Some(last) = self.last_invite {
                        if now.saturating_duration_since(last) >= Duration::from_secs(10) {
                            self.invite_count = 0;
                        }
                    }
                    self.invite_count = self.invite_count.saturating_add(1);
                    self.last_invite = Some(now);
                    if self.invite_count <= 3 {
                        return vec![Action::Send {
                            dest: "SERVER",
                            line: format!("JOIN {channel}"),
                        }];
                    }
                }
                Vec::new()
            }
            "PRIVMSG" | "NOTICE" => {
                let channel = param(0);
                let text = message.trailing().unwrap_or_default().to_string();
                if channel.starts_with('#') || channel.starts_with('&') {
                    self.on_message(
                        &channel,
                        &nick,
                        message.command == "NOTICE",
                        &text,
                        doc,
                        now,
                    )
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }

    /// An inbound coordination message from the botnet bridge:
    /// `gi` op/get-in/key requests, `mr` shares, and kill-threshold
    /// announcements. Every path degrades to a logged decline —
    /// never contradictory mode loops (coordination resilience).
    pub fn on_coordination(
        &mut self,
        input: crate::coordination::CoordInput,
        doc: &StateDocument,
        _now: Instant,
    ) -> Vec<Action> {
        use crate::coordination::{CoordEvent, CoordInput, GiVerdict};
        match input {
            CoordInput::GiO {
                from,
                channel,
                view,
            } => {
                if Self::policy(doc, &channel).is_none() {
                    return Vec::new();
                }
                // Lag suppression and op-status gates.
                if crate::coordination::lag_suppressed(
                    self.lag_secs,
                    crate::coordination::LAG_THRESHOLD,
                ) {
                    return vec![Action::Log(format!(
                        "{channel}: gi o from {from} declined — lag {}s",
                        self.lag_secs
                    ))];
                }
                if !self
                    .channels
                    .get(&channel.to_ascii_lowercase())
                    .map(|runtime| runtime.me_op)
                    .unwrap_or(false)
                {
                    return vec![Action::Log(format!(
                        "{channel}: gi o from {from} declined — we are not opped"
                    ))];
                }
                // Anti-hijack verification: their random-member probe
                // must match the userhost we see for that nick.
                let probe_nick = view.probe.split('!').next().unwrap_or_default();
                let our_probe = self
                    .channels
                    .get(&channel.to_ascii_lowercase())
                    .and_then(|runtime| runtime.members.get(probe_nick))
                    .map(|member| member.userhost(probe_nick));
                let Some(our_probe) = our_probe else {
                    return vec![
                        Action::Log(format!(
                            "{channel}: gi o from {from} declined — probe {probe_nick} unknown"
                        )),
                        Action::Coord(CoordEvent::Deflag {
                            channel: channel.clone(),
                            policy: "hijack".to_string(),
                        }),
                    ];
                };
                let members = self
                    .channels
                    .get(&channel.to_ascii_lowercase())
                    .map(|runtime| {
                        u32::try_from(
                            runtime
                                .members
                                .values()
                                .filter(|m| m.split_since.is_none())
                                .count(),
                        )
                        .unwrap_or(0)
                    })
                    .unwrap_or(0);
                let ours = crate::coordination::ChannelView {
                    network: self.network.clone().unwrap_or_default(),
                    members,
                    probe: our_probe,
                };
                match crate::coordination::verify_gi(&view, &ours) {
                    GiVerdict::Grant => {
                        // Op the requester with a cookie when a key
                        // exists; plain +o on fastop channels.
                        let key = channel.to_ascii_lowercase();
                        if let Some(forger) = self.forgers.get_mut(&key) {
                            let ts = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let (_cookie, wire) = forger.forge(&[from.as_str()], ts);
                            vec![
                                Action::Send {
                                    dest: "MODE_NEXT",
                                    line: crate::coordination::op_cookie_mode_line(
                                        &channel,
                                        &[from.as_str()],
                                        &wire,
                                    ),
                                },
                                Action::Log(format!(
                                    "{channel}: gi o grant → opping {from} (cookie)"
                                )),
                            ]
                        } else {
                            vec![
                                Action::Send {
                                    dest: "MODE_NEXT",
                                    line: format!("MODE {channel} +o {from}"),
                                },
                                Action::Log(format!(
                                    "{channel}: gi o grant → opping {from} (fastop)"
                                )),
                            ]
                        }
                    }
                    verdict => {
                        let mut actions = vec![Action::Log(format!(
                            "{channel}: gi o from {from} refused — {verdict:?}"
                        ))];
                        if verdict == GiVerdict::ProbeMismatch {
                            actions.push(Action::Coord(CoordEvent::Deflag {
                                channel,
                                policy: "hijack".to_string(),
                            }));
                        }
                        actions
                    }
                }
            }
            CoordInput::GiI {
                from,
                channel,
                userhost,
            } => {
                let Some(policy) = Self::policy(doc, &channel) else {
                    return Vec::new();
                };
                if !self
                    .channels
                    .get(&channel.to_ascii_lowercase())
                    .map(|runtime| runtime.me_op)
                    .unwrap_or(false)
                {
                    return vec![Action::Log(format!(
                        "{channel}: gi i from {from} declined — we are not opped"
                    ))];
                }
                // Probabilistic responder election: with `in-bots`
                // expected responders out of the opped net bots in
                // the channel (ourselves included), each responds
                // with probability in_bots/n.
                let opped = self.opped_nicks(&channel);
                let in_channel: Vec<String> = self
                    .net_bots
                    .iter()
                    .filter(|bot| opped.iter().any(|n| n.eq_ignore_ascii_case(bot)))
                    .cloned()
                    .collect();
                let n = u32::try_from(in_channel.len()).unwrap_or(0);
                if n == 0 {
                    return vec![Action::Log(format!(
                        "{channel}: gi i from {from} declined — no opped net bots"
                    ))];
                }
                let in_bots = crate::coordination::IN_BOTS.min(n);
                if self.rng.below(n) >= in_bots {
                    return vec![Action::Log(format!(
                        "{channel}: gi i from {from} — not elected this round"
                    ))];
                }
                let mut actions = Vec::new();
                // Remove live bans matching the requester.
                let matching: Vec<String> = self
                    .channels
                    .get(&channel.to_ascii_lowercase())
                    .map(|runtime| {
                        runtime
                            .live_bans
                            .iter()
                            .filter(|ban| mask::wild_match(ban, &userhost))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                for ban in matching {
                    actions.push(Action::Send {
                        dest: "MODE_NEXT",
                        line: format!("MODE {channel} -b {ban}"),
                    });
                }
                // Raise the limit past the current member count.
                let raise = policy
                    .settings
                    .get("limit")
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(20);
                let members = self
                    .channels
                    .get(&channel.to_ascii_lowercase())
                    .map(|runtime| runtime.members.len())
                    .unwrap_or(0);
                let target = (u32::try_from(members).unwrap_or(0)).saturating_add(raise);
                actions.push(Action::Send {
                    dest: "MODE_NEXT",
                    line: format!("MODE {channel} +l {target}"),
                });
                actions.push(Action::Send {
                    dest: "SERVER",
                    line: format!("INVITE {from} {channel}"),
                });
                // Key relay when the channel runs one.
                if let Some(key) = policy.settings.get("key") {
                    if !key.is_empty() {
                        actions.push(Action::Coord(CoordEvent::KeyRelay {
                            channel: channel.clone(),
                            key: key.clone(),
                        }));
                    }
                }
                actions.push(Action::Log(format!(
                    "{channel}: gi i → {from} invited (bans cleared, limit raised)"
                )));
                actions
            }
            CoordInput::GiK { from, channel, key } => {
                self.join_keys.insert(channel.to_ascii_lowercase(), key);
                let present = self
                    .channels
                    .get(&channel.to_ascii_lowercase())
                    .map(|runtime| runtime.active)
                    .unwrap_or(false);
                if Self::policy(doc, &channel).is_some() && !present {
                    let key = self
                        .join_keys
                        .get(&channel.to_ascii_lowercase())
                        .cloned()
                        .unwrap_or_default();
                    vec![
                        Action::Send {
                            dest: "SERVER",
                            line: format!("JOIN {channel} {key}"),
                        },
                        Action::Log(format!("{channel}: key relayed by {from} — rejoining")),
                    ]
                } else {
                    Vec::new()
                }
            }
            CoordInput::MrShare { line } => {
                if line.starts_with("MODE ") {
                    vec![
                        Action::Send {
                            dest: "MODE_NEXT",
                            line,
                        },
                        Action::Log("mr share executed".to_string()),
                    ]
                } else {
                    vec![Action::Log(format!(
                        "mr share refused — not a MODE line: {line}"
                    ))]
                }
            }
            CoordInput::KlEscalated { dead } => {
                vec![Action::Log(format!(
                    "KILL THRESHOLD crossed ({dead} bots killed) — \
                     fleet locked down (+closed +bitch +backup)"
                ))]
            }
        }
    }
}

/// Whether a mode change conflicts with the protected `chanmode`
/// setting; returns the restoring mode string (e.g. `+n`).
/// `chanmode` grammar: `ntk key l 30` / `+nt -i` — modes in a `+`
/// group must stay set, modes in a `-` group must stay unset.
fn protected_mode_conflict(
    settings: &std::collections::BTreeMap<String, String>,
    mode_char: char,
    adding: bool,
) -> Option<String> {
    let chanmode = settings.get("chanmode")?;
    let mut must_be_set = false;
    let mut must_be_unset = false;
    let mut tokens = chanmode.split_ascii_whitespace();
    if let Some(first) = tokens.next() {
        let mut adding_group = true;
        for c in first.chars() {
            match c {
                '+' => adding_group = true,
                '-' => adding_group = false,
                c if c == mode_char => {
                    if adding_group {
                        must_be_set = true;
                    } else {
                        must_be_unset = true;
                    }
                }
                _ => {}
            }
        }
    }
    if must_be_set && !adding {
        return Some(format!("+{mode_char}"));
    }
    if must_be_unset && adding {
        return Some(format!("-{mode_char}"));
    }
    None
}

impl Engine {
    /// The +take sweep: deop every non-bot opped member in shuffled
    /// batches of `modesperline` (the flags' interlock already
    /// holds closed+bitch afterwards).
    fn take_sweep(&mut self, channel: &str, _policy: &Channel, doc: &StateDocument) -> Vec<Action> {
        let mut actions = Vec::new();
        let my_nick = self.my_nick.clone();
        let mut deop: Vec<String> = {
            let runtime = self.runtime(channel);
            runtime
                .members
                .iter()
                .filter(|(nick, m)| m.opped && !nick.eq_ignore_ascii_case(&my_nick))
                .map(|(nick, _)| nick.clone())
                .collect()
        };
        // Bots with access survive the sweep.
        deop.retain(|nick| {
            let userhost = self
                .channels
                .get(&channel.to_ascii_lowercase())
                .and_then(|runtime| runtime.members.get(nick).map(|m| m.userhost(nick)))
                .unwrap_or_default();
            let _ = doc;
            let is_bot = Self::user_by_userhost(doc, &userhost)
                .map(|r| r.bot)
                .unwrap_or(false);
            !is_bot
        });
        // Shuffle (take-over must not be predictable).
        let len = u32::try_from(deop.len()).unwrap_or(0);
        for i in (1..deop.len()).rev() {
            let j = self
                .rng
                .below(u32::try_from(i).unwrap_or(0).saturating_add(1))
                as usize;
            deop.swap(i, j.min(i));
        }
        let _ = len;
        // MODES-batched deop lines (005 default 4; the negotiated
        // value reaches the engine with the runtime follow-up).
        for chunk in deop.chunks(4) {
            let args: Vec<&str> = chunk.iter().map(String::as_str).collect();
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("MODE {channel} -oooo {}", args.join(" ")),
            });
        }
        if !deop.is_empty() {
            actions.push(Action::Log(format!(
                "{channel}: take sweep deopped {}",
                deop.len()
            )));
        }
        actions
    }
}
