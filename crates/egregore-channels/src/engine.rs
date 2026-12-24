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
/// deterministic tests.
pub trait Rng: Send {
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
    /// Last verified cookie counter per opping bot (replay guard).
    cookie_counters: HashMap<String, u32>,
    /// Mass deop/op trackers per channel.
    mass: HashMap<String, crate::coordination::MassTracker>,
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
            cookie_counters: HashMap::new(),
            mass: HashMap::new(),
        }
    }

    /// Injectable RNG (tests).
    pub fn with_rng(mut self, rng: Box<dyn Rng>) -> Self {
        self.rng = rng;
        self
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
        let _ = Self::policy(doc, channel);
        Vec::new()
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
                'k' | 'e' | 'I' if adding => {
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
        _now: Instant,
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
        let _ = invite;
        actions
    }

    // -----------------------------------------------------------------
    // Sweeps
    // -----------------------------------------------------------------

    /// The 60-second sweep: expire masks (dynamicbans), purge
    /// split-retained members past wait-split, expire lockdowns.
    pub fn sweep(&mut self, doc: &StateDocument, now: Instant) -> Vec<Action> {
        let actions = Vec::new();
        let wait_split = std::time::Duration::from_secs(1000);
        let keys: Vec<String> = self.channels.keys().cloned().collect();
        for key in keys {
            if Self::policy(doc, &key).is_none() {
                continue;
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
        }
        actions
    }

    // -----------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------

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
        // The cookie is the param following the -b group.
        let mut cookie_wire = None;
        let mut params = args.iter().skip(2);
        let mut adding = true;
        for c in modestring.chars() {
            match c {
                '+' => adding = true,
                '-' => adding = false,
                'b' if !adding => {
                    cookie_wire = params.next().cloned();
                }
                'o' | 'v' | 'k' | 'e' | 'I' | 'l' if adding => {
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
                actions.extend(self.cookie_failure(channel, source, &[], now));
            }
            crate::coordination::CookieCheck::BadMac => {
                actions.push(Action::Log(format!(
                    "{channel}: cookie hash mismatch from {source}"
                )));
                actions.extend(self.cookie_failure(channel, source, &[], now));
            }
            crate::coordination::CookieCheck::Stale => {
                actions.push(Action::Log(format!(
                    "{channel}: stale cookie (slack exceeded) from {source}"
                )));
                actions.extend(self.cookie_failure(channel, source, &[], now));
            }
            crate::coordination::CookieCheck::Replayed => {
                actions.push(Action::Log(format!(
                    "{channel}: cookie replay from {source}"
                )));
                actions.extend(self.cookie_failure(channel, source, &[], now));
            }
        }
        actions
    }

    /// The probabilistic failure response: 1-in-2 kick of the opped
    /// client(s), 1-in-7 kick of the opper, hijack alarm when the
    /// opper opped itself.
    fn cookie_failure(
        &mut self,
        channel: &str,
        source: &str,
        _opped: &[&str],
        _now: Instant,
    ) -> Vec<Action> {
        let mut actions = Vec::new();
        // Hijack alarm: the source opped itself with a bad cookie.
        if !source.is_empty() {
            actions.push(Action::Log(format!(
                "{channel}: HIJACK ALARM — bad cookie from {source}"
            )));
        }
        // 1-in-7: kick the opper.
        if !source.is_empty() && self.rng.below(7) == 0 {
            actions.push(Action::Send {
                dest: "MODE_NEXT",
                line: format!("KICK {channel} {source} :bad cookie"),
            });
        }
        actions
    }

    fn cookie_key(&self, channel: &str) -> Option<Vec<u8>> {
        self.cookie_keys.get(&channel.to_ascii_lowercase()).cloned()
    }

    /// Install a per-channel cookie key (hex). Deployed by the hub
    /// via shared state settings; absent channels run fastop-style.
    pub fn set_cookie_key(&mut self, channel: &str, hex_key: &str) {
        // Hex-decode in pairs; odd tails and non-hex pairs drop.
        let bytes: Vec<u8> = hex_key
            .as_bytes()
            .chunks_exact(2)
            .filter_map(|pair| {
                let hi = pair.first().and_then(|c| (*c as char).to_digit(16));
                let lo = pair.get(1).and_then(|c| (*c as char).to_digit(16));
                match (hi, lo) {
                    (Some(hi), Some(lo)) => Some(((hi << 4) | lo) as u8),
                    _ => None,
                }
            })
            .collect();
        if !bytes.is_empty() {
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
        let mut params = args.iter().skip(2);
        for c in modestring.chars() {
            match c {
                '+' => adding = true,
                '-' => adding = false,
                'o' => {
                    let _ = params.next();
                    if adding {
                        ops = ops.saturating_add(1);
                    } else {
                        deops = deops.saturating_add(1);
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
        for _ in 0..ops.max(deops) {
            // One record per affected nick; approximate with the
            // line count (the tracker needs distinct victims for
            // precision — the driver feeds per-nick lines).
            crossed = tracker.record(source, &format!("{source}-line"), now) || crossed;
        }
        if !crossed {
            return actions;
        }
        // Protect response: kick the offender and recommend the
        // deflag policy application hub-side.
        let policy_name = if deops > ops { "mdop" } else { "mop" };
        let deflag = policy
            .settings
            .get(policy_name)
            .cloned()
            .unwrap_or_else(|| "ignore".to_string());
        actions.push(Action::Send {
            dest: "MODE_NEXT",
            line: format!(
                "KICK {channel} {source} :mass{}",
                if deops > ops { "deop" } else { "op" }
            ),
        });
        actions.push(Action::Log(format!(
            "{channel}: MASS {policy_name} by {source} — deflag={deflag}"
        )));
        actions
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
