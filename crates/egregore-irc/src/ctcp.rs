//! CTCP cloaking (openspec change `add-ctcp-cloaking`; FEATURES §6,
//! wraith `ctcp.mod` parity): one cloaking persona per leaf start,
//! persona-consistent CTCP replies, anti-dronemon reply priority,
//! auto-away cloaking, and kick/ban reason prefixes for the channel
//! engine.
//!
//! The persona corpus is data (`personas.json`, embedded) so the fake
//! identity strings refresh without code changes. No reply path may
//! leak the real client version, OS, uptime, or any internal state —
//! the corpus is the only source of identity strings.

use std::time::{Duration, Instant};

use serde::Deserialize;

/// The embedded persona corpus.
const CORPUS: &str = include_str!("personas.json");

/// Maximum CTCP payload echoed back (PING/ECHO).
const MAX_ECHO: usize = 80;

/// Anti-dronemon: at most this many replies per window go out at
/// server priority (wraith `first_ctcp_check < 2`).
const FAST_REPLIES_PER_WINDOW: u32 = 2;
const FAST_WINDOW: Duration = Duration::from_secs(60);

/// Direct CTCP flood bound per source (channel CTCPs ride the
/// channel engine's `flood-ctcp` path instead).
const CTCP_FLOOD_MAX: u32 = 5;
const CTCP_FLOOD_WINDOW: Duration = Duration::from_secs(30);

/// Wraith's minutely away cycle: 1-in-N chances per minute.
const AVGAWAYTIME: u32 = 60;
const AVGHERETIME: u32 = 5;
const AWAY_TICK: Duration = Duration::from_secs(60);

#[derive(Debug, Deserialize)]
struct Corpus {
    environment: Environment,
    personas: Vec<PersonaData>,
}

#[derive(Debug, Deserialize)]
struct Environment {
    os: Vec<(String, String)>,
    bxver: Vec<String>,
    mircver: Vec<String>,
    realnames: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct PersonaData {
    id: u32,
    name: String,
    version: String,
    userinfo: String,
    finger_suffix: Vec<String>,
    autoaway: String,
    away_line: String,
    kick_prefix: String,
    bankick_prefix: String,
}

fn corpus() -> &'static Corpus {
    static CORPUS_CELL: std::sync::OnceLock<Corpus> = std::sync::OnceLock::new();
    CORPUS_CELL.get_or_init(|| {
        serde_json::from_str(CORPUS).unwrap_or(Corpus {
            environment: Environment {
                os: vec![("Linux".to_string(), "2.4.29".to_string())],
                bxver: vec!["1.1-final".to_string()],
                mircver: vec!["6.16".to_string()],
                realnames: vec!["just looking around".to_string()],
            },
            personas: Vec::new(),
        })
    })
}

/// Small xorshift RNG (deterministic under an injected seed for
/// tests; seeded from the clock otherwise).
#[derive(Debug, Clone)]
pub struct CloakRng(u64);

impl CloakRng {
    pub fn new() -> Self {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E3779B97F4A7C15);
        CloakRng(seed | 1)
    }

    pub fn seeded(seed: u64) -> Self {
        CloakRng(seed | 1)
    }

    /// Uniform 0..max.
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

impl Default for CloakRng {
    fn default() -> Self {
        Self::new()
    }
}

/// Where a reply should be queued (mirrors the scheduler dests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyQueue {
    /// Server priority (anti-dronemon fast path).
    Server,
    /// The slow grace queue (wraith DP_HELP).
    Help,
}

/// The adopted cloaking identity.
#[derive(Debug, Clone)]
pub struct Cloak {
    persona: PersonaData,
    /// Fabricated environment (rotating per start).
    os: String,
    osver: String,
    bxver: String,
    mircver: String,
    realname: String,
    /// Anti-dronemon budget (count, window anchor).
    fast_count: u32,
    fast_anchor: Instant,
    /// Direct-CTCP flood counters per source.
    flood: std::collections::HashMap<String, (u32, Instant)>,
    /// Away-cycle state: away since (fabricated), here since, last
    /// minutely tick.
    away_since: Option<std::time::SystemTime>,
    here_since: Option<Instant>,
    last_away_tick: Option<Instant>,
    rng: CloakRng,
}

impl Cloak {
    /// Adopt a persona: `pin` selects a corpus id (`cloak-script`),
    /// None rolls one at random.
    pub fn adopt(pin: Option<u32>, rng: CloakRng) -> Option<Self> {
        let corpus = corpus();
        if corpus.personas.is_empty() {
            return None;
        }
        let mut rng = rng;
        let persona = match pin {
            Some(id) => corpus
                .personas
                .iter()
                .find(|persona| persona.id == id)
                .cloned()?,
            None => {
                let pick = rng.below(u32::try_from(corpus.personas.len()).unwrap_or(1));
                corpus.personas.get(pick as usize).cloned()?
            }
        };
        let env = &corpus.environment;
        let os = env
            .os
            .get(rng.below(u32::try_from(env.os.len()).unwrap_or(1)) as usize)
            .cloned()
            .unwrap_or(("Linux".to_string(), "2.4.29".to_string()));
        let mut pick = |list: &[String]| {
            list.get(rng.below(u32::try_from(list.len()).unwrap_or(1)) as usize)
                .cloned()
                .unwrap_or_default()
        };
        Some(Cloak {
            persona,
            os: os.0,
            osver: os.1,
            bxver: pick(&env.bxver),
            mircver: pick(&env.mircver),
            realname: pick(&env.realnames),
            fast_count: 0,
            fast_anchor: Instant::now(),
            flood: std::collections::HashMap::new(),
            away_since: None,
            here_since: None,
            last_away_tick: None,
            rng,
        })
    }

    /// The persona's corpus id (for re-pin checks).
    pub fn persona_id(&self) -> u32 {
        self.persona.id
    }

    /// The persona name (diagnostics only).
    pub fn persona_name(&self) -> &str {
        &self.persona.name
    }

    /// Kick reason prefix for the channel engine.
    pub fn kick_prefix(&self) -> &str {
        &self.persona.kick_prefix
    }

    /// Ban-kick reason prefix for the channel engine.
    pub fn bankick_prefix(&self) -> &str {
        &self.persona.bankick_prefix
    }

    /// Rewrite `KICK #chan nick :reason` with the persona prefix
    /// (empty prefix leaves the line untouched).
    pub fn dress_kick(&self, line: &str) -> String {
        let prefix = self.kick_prefix();
        if prefix.is_empty() || !line.starts_with("KICK ") {
            return line.to_string();
        }
        // KICK <chan> <nick> :<reason>
        let mut parts = line.splitn(3, ' ');
        let _kick = parts.next().unwrap_or("");
        let chan = parts.next().unwrap_or("");
        let rest = match parts.next() {
            Some(rest) if rest.contains(':') => rest,
            _ => return line.to_string(),
        };
        match rest.split_once(':') {
            Some((nick, reason)) => format!("KICK {chan} {nick}:{prefix}{reason}"),
            None => line.to_string(),
        }
    }

    fn render(&self, template: &str) -> String {
        template
            .replace("{bxver}", &self.bxver)
            .replace("{os}", &self.os)
            .replace("{osver}", &self.osver)
            .replace("{mircver}", &self.mircver)
            .replace("{realname}", &self.realname)
            .replace("{autoaway}", &self.persona.autoaway)
    }

    /// Fabricated away-time string for the current away state
    /// ("2h13m4s" family — never the real uptime).
    fn away_time(&self) -> String {
        let gone = match self.away_since {
            Some(since) => std::time::SystemTime::now()
                .duration_since(since)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            None => 0,
        };
        let (hrs, rem) = (gone / 3600, gone % 3600);
        let (min, sec) = (rem / 60, rem % 60);
        if hrs > 0 {
            format!("{hrs}h {min}m {sec}s")
        } else if min > 0 {
            format!("{min}m {sec}s")
        } else {
            format!("{sec}s")
        }
    }

    fn queue_for(&mut self, now: Instant) -> ReplyQueue {
        if now.saturating_duration_since(self.fast_anchor) >= FAST_WINDOW {
            self.fast_anchor = now;
            self.fast_count = 0;
        }
        if self.fast_count < FAST_REPLIES_PER_WINDOW {
            self.fast_count = self.fast_count.saturating_add(1);
            ReplyQueue::Server
        } else {
            ReplyQueue::Help
        }
    }

    fn flood_check(&mut self, from: &str, now: Instant) -> bool {
        let entry = self.flood.entry(from.to_string()).or_insert((0, now));
        if now.saturating_duration_since(entry.1) >= CTCP_FLOOD_WINDOW {
            *entry = (0, now);
        }
        entry.0 = entry.0.saturating_add(1);
        entry.0 <= CTCP_FLOOD_MAX
    }

    /// Handle one inbound CTCP (`\x01KEYWORD payload\x01` body of a
    /// PRIVMSG addressed to us). Returns the NOTICE reply line and
    /// its queue, or None (silent CTCPs, floods, malformed input).
    pub fn reply(&mut self, from: &str, body: &str, now: Instant) -> Option<(ReplyQueue, String)> {
        let body = body.strip_prefix('\u{1}')?;
        let keyword_raw = body.split(' ').next().unwrap_or("");
        let keyword = keyword_raw.trim_end_matches('\u{1}').to_ascii_uppercase();
        if keyword.is_empty() {
            return None;
        }
        let payload = body
            .strip_prefix(keyword_raw)
            .unwrap_or("")
            .trim_start()
            .trim_end_matches('\u{1}');
        // Flood gate per source.
        if !self.flood_check(from, now) {
            return None;
        }
        let queue = self.queue_for(now);
        let notice = |text: String| format!("NOTICE {from} :\u{1}{text}\u{1}");
        let echo = |payload: &str| {
            (payload.len() <= MAX_ECHO)
                .then(|| format!("{} {payload}", keyword_raw.trim_end_matches('\u{1}')))
        };
        let reply_body = match keyword.as_str() {
            "VERSION" => Some(self.render(&self.persona.version)),
            "USERINFO" => {
                let rendered = self.render(&self.persona.userinfo);
                (!rendered.is_empty()).then_some(rendered)
            }
            "FINGER" => {
                // Cloak-aware fabricated idle: away state shapes the
                // number; cypress appends its themed suffix.
                let idle = match self.away_since {
                    Some(_) => self.away_time(),
                    None => format!("{}m", self.rng.below(57).saturating_add(3)),
                };
                let suffix = if self.persona.finger_suffix.is_empty() {
                    String::new()
                } else {
                    let pick = self
                        .rng
                        .below(u32::try_from(self.persona.finger_suffix.len()).unwrap_or(1));
                    self.persona
                        .finger_suffix
                        .get(pick as usize)
                        .cloned()
                        .unwrap_or_default()
                };
                Some(format!("{} ({}){}", self.realname, idle, suffix))
            }
            "CLIENTINFO" => {
                if payload.is_empty() {
                    Some(
                        "SED UTC ACTION DCC CDCC BDCC XDCC VERSION CLIENTINFO \
                         USERINFO ERRMSG FINGER TIME PING ECHO INVITE WHOAMI OP \
                         OPS UNBAN IDENT XLINK UPTIME :Use CLIENTINFO <COMMAND> \
                         to get more specific information"
                            .to_string(),
                    )
                } else {
                    let what = payload.to_ascii_uppercase();
                    let info = match what.as_str() {
                        "CLIENTINFO" => {
                            "CLIENTINFO gives information about available CTCP commands"
                        }
                        "FINGER" => "FINGER shows real name, login name and idle time of user",
                        "USERINFO" => "USERINFO returns user information",
                        "VERSION" => "VERSION shows client version information",
                        "PING" => "PING returns the arguments it receives",
                        "TIME" => "TIME tells you the time on the user's host",
                        "ECHO" => "ECHO returns the arguments it receives",
                        "ERRMSG" => "ERRMSG returns the error message",
                        _ => return None,
                    };
                    Some(format!("{what} {info}"))
                }
            }
            "PING" | "ECHO" | "ERRMSG" => echo(payload),
            "TIME" => Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .and_then(|d| {
                        let secs = d.as_secs();
                        // Civil UTC rendering (Hinnant, checked
                        // arithmetic) — a time string is not identity.
                        let days = secs / 86_400;
                        let rem = secs % 86_400;
                        let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
                        let z = i64::try_from(days).ok()?.checked_add(719_468)?;
                        let era = z.div_euclid(146_097);
                        let doe = z.rem_euclid(146_097);
                        let yoe = doe
                            .checked_sub(doe / 1460)?
                            .checked_add(doe / 36_524)?
                            .checked_sub(doe / 146_096)?
                            / 365;
                        let y = yoe.checked_add(era.checked_mul(400)?)?;
                        let doy = doe.checked_sub(
                            365i64
                                .checked_mul(yoe)?
                                .checked_add(yoe / 4)?
                                .checked_sub(yoe / 100)?,
                        )?;
                        let mp = 5i64.checked_mul(doy)?.checked_add(2)? / 153;
                        let d = doy
                            .checked_sub((153i64.checked_mul(mp)?.checked_add(2)?) / 5)?
                            .checked_add(1)?;
                        let month = if mp < 10 {
                            mp.checked_add(3)?
                        } else {
                            mp.checked_sub(9)?
                        };
                        let year = if month <= 2 {
                            y.checked_add(1)?
                        } else {
                            y
                        };
                        Some(format!("{year}-{month:02}-{d:02} {h:02}:{m:02}:{s:02}"))
                    })
                    .unwrap_or_else(|| "sometime".to_string()),
            ),
            // Silent CTCPs: OP/OPS/INVITE/UNBAN/WHOAMI are denied by
            // silence (no client answers them — replying would be the
            // fingerprint), DCC/CHAT gets no special handling and no
            // listener ever opens.
            _ => None,
        };
        reply_body.map(|text| (queue, notice(text)))
    }

    /// The minutely auto-away cycle (wraith `ctcp_minutely`): mostly
    /// here, occasionally away with a backdated since-time, away
    /// lines re-sent to keep the gone-time display moving. Returns
    /// the AWAY line to send (via the Help queue).
    pub fn away_tick(&mut self, now: Instant) -> Option<String> {
        if let Some(last) = self.last_away_tick {
            if now.saturating_duration_since(last) < AWAY_TICK {
                return None;
            }
        }
        self.last_away_tick = Some(now);
        match (self.away_since.is_some(), self.here_since) {
            (false, None) => {
                // First tick: mark here, clear away.
                self.here_since = Some(now);
                Some("AWAY :".to_string())
            }
            (false, Some(_)) => {
                // 1-in-AVGHERETIME per minute: go away, backdated.
                if self.rng.below(AVGHERETIME) == 0 {
                    self.away_since = Some(
                        std::time::SystemTime::now()
                            .checked_sub(std::time::Duration::from_secs(600))
                            .unwrap_or_else(std::time::SystemTime::now),
                    );
                    self.here_since = None;
                    Some(self.away_line())
                } else {
                    None
                }
            }
            (true, _) => {
                // 1-in-AVGAWAYTIME per minute: come back.
                if self.rng.below(AVGAWAYTIME) == 0 {
                    self.away_since = None;
                    self.here_since = Some(now);
                    Some("AWAY :".to_string())
                } else {
                    // Re-send the away line (refreshes gone-time).
                    Some(self.away_line())
                }
            }
            (false, None) => None, // unreachable, kept for exhaustiveness
        }
    }

    fn away_line(&self) -> String {
        let rendered = self
            .render(&self.persona.away_line)
            .replace("{awaytime}", &self.away_time());
        format!("AWAY :{rendered}")
    }

    /// Console-idle auto-away (dcc-autoaway): called by the hub-side
    /// bridge; sets away with the persona message.
    pub fn set_console_away(&mut self) -> String {
        if self.away_since.is_none() {
            self.away_since = Some(
                std::time::SystemTime::now()
                    .checked_sub(std::time::Duration::from_secs(600))
                    .unwrap_or_else(std::time::SystemTime::now),
            );
        }
        self.away_line()
    }

    /// Console activity resumes: clear away.
    pub fn clear_console_away(&mut self) -> String {
        self.away_since = None;
        self.here_since = Some(Instant::now());
        "AWAY :".to_string()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )]

    use super::*;

    fn cloak(pin: Option<u32>, seed: u64) -> Cloak {
        Cloak::adopt(pin, CloakRng::seeded(seed)).unwrap()
    }

    #[test]
    fn persona_pinning_and_coherence() {
        let c = cloak(Some(9), 1);
        assert_eq!(c.persona_id(), 9);
        assert_eq!(c.persona_name(), "mirc");
        // Random adoption always yields a valid persona.
        for seed in 0..50u64 {
            let c = cloak(None, seed);
            assert!((1..=10).contains(&c.persona_id()));
        }
        // Unknown pins fail cleanly.
        assert!(Cloak::adopt(Some(999), CloakRng::seeded(1)).is_none());
    }

    #[test]
    fn version_reply_is_persona_consistent() {
        let mut c = cloak(Some(1), 1);
        let now = Instant::now();
        let (queue, line) = c.reply("prober", "\u{1}VERSION\u{1}", now).unwrap();
        assert!(line.starts_with("NOTICE prober :\u{1}"));
        assert!(line.contains("BitchX-"), "{line}");
        assert!(line.contains("Keep it to yourself"));
        // First reply of the window is fast (dronemon).
        assert_eq!(queue, ReplyQueue::Server);
        // Same persona answers USERINFO with the same identity.
        let mut c2 = cloak(Some(2), 3);
        let (_, v) = c2.reply("p", "\u{1}VERSION\u{1}", now).unwrap();
        let (_, u) = c2.reply("p", "\u{1}USERINFO\u{1}", now).unwrap();
        assert!(v.contains("rackrock"), "{v}");
        assert!(u.contains("crack addict"), "{u}");
    }

    #[test]
    fn no_identity_leakage_any_persona() {
        let now = Instant::now();
        for id in 1..=10u32 {
            let mut c = cloak(Some(id), 7);
            for probe in ["VERSION", "USERINFO", "FINGER", "CLIENTINFO", "TIME"] {
                if let Some((_, line)) = c.reply("x", &format!("\u{1}{probe}\u{1}"), now) {
                    let lower = line.to_ascii_lowercase();
                    assert!(!lower.contains("egregore"), "{id}/{probe}: {line}");
                    assert!(!lower.contains("cargo"), "{id}/{probe}: {line}");
                    assert!(!lower.contains("rust"), "{id}/{probe}: {line}");
                    assert!(!lower.contains("darwin"), "{id}/{probe}: {line}");
                    assert!(!lower.contains("macos"), "{id}/{probe}: {line}");
                }
            }
        }
    }

    #[test]
    fn ping_echo_bounded() {
        let mut c = cloak(Some(1), 1);
        let now = Instant::now();
        let (_, line) = c.reply("p", "\u{1}PING 12345\u{1}", now).unwrap();
        assert!(line.contains("PING 12345"), "{line}");
        // Oversized payloads are dropped.
        let long = "x".repeat(MAX_ECHO + 1);
        assert!(c
            .reply(
                "p",
                &format!("\u{1}PING {long}\u{1}",),
                now + Duration::from_secs(61)
            )
            .is_none());
    }

    #[test]
    fn dronemon_priority_window() {
        let mut c = cloak(Some(1), 1);
        let now = Instant::now();
        let first = c.reply("a", "\u{1}VERSION\u{1}", now).unwrap().0;
        let second = c.reply("a", "\u{1}VERSION\u{1}", now).unwrap().0;
        let third = c.reply("a", "\u{1}VERSION\u{1}", now).unwrap().0;
        assert_eq!(first, ReplyQueue::Server);
        assert_eq!(second, ReplyQueue::Server);
        assert_eq!(third, ReplyQueue::Help);
        // A fresh window restores the fast path.
        let later = now + FAST_WINDOW + Duration::from_secs(1);
        assert_eq!(
            c.reply("a", "\u{1}VERSION\u{1}", later).unwrap().0,
            ReplyQueue::Server
        );
    }

    #[test]
    fn ctcp_flood_goes_silent() {
        let mut c = cloak(Some(1), 1);
        let mut now = Instant::now();
        let mut answered = 0;
        for i in 0..8u32 {
            now += Duration::from_secs(u64::from(i));
            if c.reply("floody", "\u{1}VERSION\u{1}", now).is_some() {
                answered += 1;
            }
        }
        assert_eq!(answered, CTCP_FLOOD_MAX, "answers stop past the bound");
        // Another source is unaffected.
        assert!(c.reply("calm", "\u{1}VERSION\u{1}", now).is_some());
    }

    #[test]
    fn silent_and_malformed_ctcps() {
        let mut c = cloak(Some(1), 1);
        let now = Instant::now();
        for silent in [
            "OP",
            "OPS",
            "INVITE",
            "UNBAN",
            "WHOAMI",
            "DCC CHAT chat 1 2",
        ] {
            assert!(
                c.reply("x", &format!("\u{1}{silent}\u{1}"), now).is_none(),
                "{silent} must stay silent"
            );
        }
        // Malformed shapes: no leading 0x01, empty keyword, binary.
        assert!(c.reply("x", "VERSION", now).is_none());
        assert!(c.reply("x", "\u{1}\u{1}", now).is_none());
        assert!(c.reply("x", "\u{1}\u{0}VERSION\u{1}", now).is_none());
        assert!(c.reply("x", "\u{1}VERSI\u{0}ON x\u{1}", now).is_none());
    }

    #[test]
    fn finger_fabricates_idle() {
        let mut c = cloak(Some(1), 1);
        let now = Instant::now();
        let (_, line) = c.reply("p", "\u{1}FINGER\u{1}", now).unwrap();
        assert!(line.contains("m)"), "fabricated idle minutes: {line}");
        // Cypress appends a themed suffix.
        let mut cy = cloak(Some(8), 1);
        let (_, line) = cy.reply("p", "\u{1}FINGER\u{1}", now).unwrap();
        assert!(line.contains(" :"), "cypress suffix: {line}");
    }

    #[test]
    fn clientinfo_specific_and_full() {
        let mut c = cloak(Some(1), 1);
        let now = Instant::now();
        let (_, full) = c.reply("p", "\u{1}CLIENTINFO\u{1}", now).unwrap();
        assert!(
            full.contains("VERSION") && full.contains("CLIENTINFO <COMMAND>"),
            "{full}"
        );
        let (_, spec) = c.reply("p", "\u{1}CLIENTINFO finger\u{1}", now).unwrap();
        assert!(spec.contains("FINGER shows"), "{spec}");
        assert!(c.reply("p", "\u{1}CLIENTINFO nonsense\u{1}", now).is_none());
    }

    #[test]
    fn away_cycle_flows() {
        let mut c = cloak(Some(1), 42);
        let mut t = Instant::now();
        // Force the away transition deterministically: first tick
        // marks here, then 1-in-5 roll happens on some minute.
        let clear = c.away_tick(t).unwrap();
        assert_eq!(clear, "AWAY :");
        let mut away_line = None;
        for _minute in 1..=200u32 {
            t += AWAY_TICK;
            if let Some(line) = c.away_tick(t) {
                if line != "AWAY :" {
                    away_line = Some(line);
                    break;
                }
            }
        }
        let line = away_line.expect("eventually goes away");
        assert!(line.starts_with("AWAY :"), "{line}");
        assert!(line.contains("Auto-Away"), "{line}");
    }

    #[test]
    fn kick_prefix_dressing() {
        let c = cloak(Some(5), 1); // argon: "(ar) " prefix
        let dressed = c.dress_kick("KICK #lab evil :banned");
        assert_eq!(
            dressed,
            "KICK #lab evil :\u{1f}(\u{1f}ar\u{1f})\u{1f} banned"
        );
        // Empty prefix personas leave the line alone.
        let plain = cloak(Some(1), 1);
        assert_eq!(
            plain.dress_kick("KICK #lab evil :banned"),
            "KICK #lab evil :banned"
        );
        // Non-kick lines untouched.
        assert_eq!(plain.dress_kick("MODE #lab +b *!*@x"), "MODE #lab +b *!*@x");
    }
}
