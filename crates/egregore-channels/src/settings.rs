//! The chanset surface (openspec change `add-channel-engine`;
//! FEATURES §7.2, wraith `chanmisc.cc` parity — defaults and bounds
//! from the upstream tables).
//!
//! Settings live on the persisted `Channel::settings` map as
//! strings; this module owns parsing/validation and typed access
//! with wraith defaults.

use std::collections::BTreeMap;

use crate::flood::FloodSpec;

/// Deflag policy values (`ignore|deop|kick|delete|react`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Deflag {
    #[default]
    Ignore,
    Deop,
    Kick,
    Delete,
    React,
}

impl Deflag {
    pub fn parse(text: &str) -> Option<Deflag> {
        match text {
            "ignore" => Some(Deflag::Ignore),
            "deop" => Some(Deflag::Deop),
            "kick" => Some(Deflag::Kick),
            "delete" => Some(Deflag::Delete),
            "react" => Some(Deflag::React),
            _ => None,
        }
    }
}

/// `Op|Voice|User|None` access selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Access4 {
    #[default]
    None,
    Op,
    Voice,
    User,
}

impl Access4 {
    pub fn parse(text: &str) -> Option<Access4> {
        match text {
            "none" | "0" => Some(Access4::None),
            "op" | "1" => Some(Access4::Op),
            "voice" | "2" => Some(Access4::Voice),
            "user" | "3" => Some(Access4::User),
            _ => None,
        }
    }
}

/// `Op|Voice|None` flood-exempt selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Access3 {
    #[default]
    None,
    Op,
    Voice,
}

impl Access3 {
    pub fn parse(text: &str) -> Option<Access3> {
        match text {
            "none" | "0" => Some(Access3::None),
            "op" | "1" => Some(Access3::Op),
            "voice" | "2" => Some(Access3::Voice),
            _ => None,
        }
    }
}

/// `none|voice|op` homechan-user selectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HomechanUser {
    #[default]
    None,
    Voice,
    Op,
}

impl HomechanUser {
    pub fn parse(text: &str) -> Option<HomechanUser> {
        match text {
            "none" | "0" => Some(HomechanUser::None),
            "voice" | "1" => Some(HomechanUser::Voice),
            "op" | "2" => Some(HomechanUser::Op),
            _ => None,
        }
    }
}

/// Flood setting keys and their wraith defaults (`thr:time`; 0:0 =
/// off). The `*` wildcard applies one value to every key.
pub const FLOOD_KEYS: [(&str, (u32, u64)); 12] = [
    ("flood-chan", (0, 0)),
    ("flood-bytes", (0, 0)),
    ("flood-ctcp", (5, 30)),
    ("flood-join", (0, 0)),
    ("flood-kick", (0, 0)),
    ("flood-deop", (8, 10)),
    ("flood-nick", (0, 0)),
    ("flood-mpub", (20, 1)),
    ("flood-mbytes", (1000, 1)),
    ("flood-mctcp", (7, 1)),
    ("flood-mjoin", (6, 1)),
    // Mass aggregate for pub/bytes/ctcp uses the m* keys above;
    // this slot keeps the table aligned with wraith's 12 settings.
    ("flood-mdeop", (0, 0)),
];

/// Flood spec for `key` from the map (wraith default when absent or
/// disabled).
pub fn flood_setting(map: &BTreeMap<String, String>, key: &str) -> FloodSpec {
    let default = FLOOD_KEYS
        .iter()
        .find(|(known, _)| *known == key)
        .map(|(_, spec)| *spec)
        .unwrap_or((0, 0));
    match map.get(key).and_then(|v| FloodSpec::parse(v)) {
        Some(spec) => spec,
        None => FloodSpec {
            count: default.0,
            secs: default.1,
        },
    }
}

/// A validated chanset change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingOutcome {
    Applied,
    /// `flood-* N:T` — applied to every flood key.
    AppliedAllFloods,
    Rejected(String),
    /// Wraith silently ignored these (dead `need-*`, legacy opts).
    Ignored,
}

/// Typed default table access.
pub struct ChanSettings;

impl ChanSettings {
    /// Apply one `name value` chanset pair to the map with wraith
    /// validation. Total: never panics; bad values are rejected.
    pub fn apply(map: &mut BTreeMap<String, String>, name: &str, value: &str) -> SettingOutcome {
        let name = name.trim();
        let value = value.trim();
        // Flood family (including `*`).
        if name == "flood-*" {
            let spec = if let Some((count, None)) = value
                .split_once(':')
                .map(|(c, t)| (c.parse::<u32>().unwrap_or(0), t.parse::<u64>().ok()))
            {
                // bare `N` ⇒ time=1
                FloodSpec { count, secs: 1 }
            } else {
                match FloodSpec::parse(value) {
                    Some(spec) => spec,
                    None => return SettingOutcome::Rejected("bad flood spec".to_string()),
                }
            };
            for (key, _) in FLOOD_KEYS {
                map.insert(key.to_string(), format!("{}:{}", spec.count, spec.secs));
            }
            return SettingOutcome::AppliedAllFloods;
        }
        if let Some(family) = name.strip_prefix("flood-") {
            // flood-exempt / flood-lock-time are regular settings,
            // not flood thresholds — they fall through to the main
            // match below.
            let is_threshold = FLOOD_KEYS.iter().any(|(known, _)| *known == name);
            if !is_threshold && family != "exempt" && family != "lock-time" && family != "*" {
                // Unknown flood-x swallowed for forward-compat.
                return SettingOutcome::Ignored;
            }
            if is_threshold {
                let spec = match value.split_once(':') {
                    Some(_) => FloodSpec::parse(value),
                    None => value.parse::<u32>().ok().map(|count| FloodSpec {
                        count,
                        secs: 1, // bare number ⇒ 1s window
                    }),
                };
                return match spec {
                    Some(spec) if spec.is_enabled() || value == "0:0" => {
                        map.insert(name.to_string(), format!("{}:{}", spec.count, spec.secs));
                        SettingOutcome::Applied
                    }
                    _ => SettingOutcome::Rejected("bad flood spec".to_string()),
                };
            }
        }
        let bounded_u32 = |min: u32, max: u32| -> Option<u32> {
            value.parse::<u32>().ok().filter(|v| *v >= min && *v <= max)
        };
        match name {
            "chanmode" | "topic" | "fish-key" => {
                let cleaned: String = value
                    .chars()
                    .take(120)
                    .map(|c| match c {
                        '{' => '[',
                        '}' => ']',
                        _ => c,
                    })
                    .collect();
                map.insert(name.to_string(), cleaned);
                SettingOutcome::Applied
            }
            "groups" => {
                let groups: Vec<String> = value
                    .split(',')
                    .map(|g| g.trim().to_string())
                    .filter(|g| !g.is_empty())
                    .collect();
                map.insert(
                    name.to_string(),
                    groups
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| "main".to_string()),
                );
                SettingOutcome::Applied
            }
            "limit" => match bounded_u32(0, u32::MAX) {
                Some(limit) => {
                    map.insert(name.to_string(), limit.to_string());
                    SettingOutcome::Applied
                }
                None => SettingOutcome::Rejected("limit must be ≥ 0".to_string()),
            },
            "ban-time" | "exempt-time" | "invite-time" => match bounded_u32(0, 525_600) {
                Some(minutes) => {
                    map.insert(name.to_string(), minutes.to_string());
                    SettingOutcome::Applied
                }
                None => SettingOutcome::Rejected("time must be 0..=525600 minutes".to_string()),
            },
            "caps-limit" | "capslimit" => match bounded_u32(0, 100) {
                Some(pct) => {
                    map.insert("caps-limit".to_string(), pct.to_string());
                    SettingOutcome::Applied
                }
                None => SettingOutcome::Rejected("caps-limit must be 0..=100".to_string()),
            },
            "color-limit" | "colorlimit" => match value.parse::<u32>() {
                Ok(limit) => {
                    map.insert("color-limit".to_string(), limit.to_string());
                    SettingOutcome::Applied
                }
                Err(_) => SettingOutcome::Rejected("color-limit must be a number".to_string()),
            },
            "flood-lock-time" => match bounded_u32(1, 86_400) {
                Some(secs) => {
                    map.insert(name.to_string(), secs.to_string());
                    SettingOutcome::Applied
                }
                None => SettingOutcome::Rejected("flood-lock-time must be 1..=86400".to_string()),
            },
            "auto-delay" => match bounded_u32(0, 600) {
                Some(secs) => {
                    map.insert(name.to_string(), secs.to_string());
                    SettingOutcome::Applied
                }
                None => SettingOutcome::Rejected("auto-delay must be 0..=600".to_string()),
            },
            "ban-type" => match bounded_u32(0, 29) {
                Some(t) => {
                    map.insert(name.to_string(), t.to_string());
                    SettingOutcome::Applied
                }
                None => SettingOutcome::Rejected("ban-type must be 0..=29".to_string()),
            },
            "closed-ban" | "voice-moderate" | "closed-invite" | "closed-private"
            | "voice-non-ident" | "protect-backup" => match value.parse::<u32>() {
                Ok(flag) if flag <= 1 => {
                    map.insert(name.to_string(), flag.to_string());
                    SettingOutcome::Applied
                }
                _ => SettingOutcome::Rejected(format!("{name} must be 0 or 1")),
            },
            "bad-cookie" | "manop" | "mdop" | "mop" | "revenge" => match Deflag::parse(value) {
                Some(_) => {
                    map.insert(name.to_string(), value.to_string());
                    SettingOutcome::Applied
                }
                None => SettingOutcome::Rejected(format!(
                    "{name} must be ignore|deop|kick|delete|react"
                )),
            },
            "knock" | "closed-exempt" => match Access4::parse(value) {
                Some(level) => {
                    map.insert(name.to_string(), format!("{}", level as u32));
                    SettingOutcome::Applied
                }
                None => SettingOutcome::Rejected(format!("{name} must be op|voice|user|none")),
            },
            "flood-exempt" => match Access3::parse(value) {
                Some(level) => {
                    map.insert(name.to_string(), format!("{}", level as u32));
                    SettingOutcome::Applied
                }
                None => SettingOutcome::Rejected("flood-exempt must be op|voice|none".to_string()),
            },
            "homechan-user" => match HomechanUser::parse(value) {
                Some(_) => {
                    map.insert(name.to_string(), value.to_string());
                    SettingOutcome::Applied
                }
                None => SettingOutcome::Rejected("homechan-user must be none|voice|op".to_string()),
            },
            _ if name.starts_with("need-") => SettingOutcome::Ignored, // dead upstream
            _ => SettingOutcome::Rejected(format!("unknown setting `{name}`")),
        }
    }

    /// Seed a fresh channel's map with the wraith defaults.
    pub fn defaults() -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for (key, (count, secs)) in FLOOD_KEYS {
            map.insert(key.to_string(), format!("{count}:{secs}"));
        }
        for (key, value) in [
            ("chanmode", "nt"),
            ("groups", "main"),
            ("limit", "20"),
            ("ban-time", "0"),
            ("exempt-time", "0"),
            ("invite-time", "0"),
            ("caps-limit", "0"),
            ("color-limit", "0"),
            ("closed-ban", "0"),
            ("closed-invite", "1"),
            ("closed-private", "1"),
            ("voice-moderate", "1"),
            ("voice-non-ident", "1"),
            ("bad-cookie", "ignore"),
            ("manop", "ignore"),
            ("mdop", "ignore"),
            ("mop", "ignore"),
            ("revenge", "react"),
            ("knock", "0"),
            ("flood-exempt", "0"),
            ("flood-lock-time", "120"),
            ("auto-delay", "5"),
            ("ban-type", "3"),
            ("homechan-user", "none"),
            ("protect-backup", "1"),
        ] {
            map.insert(key.to_string(), value.to_string());
        }
        map
    }

    /// The `default` pseudo-channel inheritance: missing keys in
    /// `channel` fall back to `default`'s value.
    pub fn inherit(channel: &mut BTreeMap<String, String>, default: &BTreeMap<String, String>) {
        for (key, value) in default {
            channel.entry(key.clone()).or_insert_with(|| value.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn defaults_match_wraith() {
        let map = ChanSettings::defaults();
        assert_eq!(map.get("ban-type").map(String::as_str), Some("3"));
        assert_eq!(map.get("flood-lock-time").map(String::as_str), Some("120"));
        assert_eq!(map.get("auto-delay").map(String::as_str), Some("5"));
        assert_eq!(map.get("limit").map(String::as_str), Some("20"));
        assert_eq!(map.get("revenge").map(String::as_str), Some("react"));
        assert_eq!(map.get("groups").map(String::as_str), Some("main"));
        assert_eq!(map.get("caps-limit").map(String::as_str), Some("0"));
        assert_eq!(
            flood_setting(&map, "flood-ctcp"),
            FloodSpec { count: 5, secs: 30 }
        );
        assert_eq!(
            flood_setting(&map, "flood-deop"),
            FloodSpec { count: 8, secs: 10 }
        );
        assert_eq!(
            flood_setting(&map, "flood-mjoin"),
            FloodSpec { count: 6, secs: 1 }
        );
        assert!(!flood_setting(&map, "flood-chan").is_enabled());
    }

    #[test]
    fn validation_bounds() {
        let mut map = ChanSettings::defaults();
        assert!(matches!(
            ChanSettings::apply(&mut map, "caps-limit", "101"),
            SettingOutcome::Rejected(_)
        ));
        assert!(matches!(
            ChanSettings::apply(&mut map, "ban-type", "30"),
            SettingOutcome::Rejected(_)
        ));
        assert!(matches!(
            ChanSettings::apply(&mut map, "ban-type", "29"),
            SettingOutcome::Applied
        ));
        assert!(matches!(
            ChanSettings::apply(&mut map, "revenge", "nuke"),
            SettingOutcome::Rejected(_)
        ));
        assert!(matches!(
            ChanSettings::apply(&mut map, "flood-exempt", "user"),
            SettingOutcome::Rejected(_)
        ));
        assert!(matches!(
            ChanSettings::apply(&mut map, "need-op", "@"),
            SettingOutcome::Ignored
        ));
        assert!(matches!(
            ChanSettings::apply(&mut map, "nope", "1"),
            SettingOutcome::Rejected(_)
        ));
    }

    #[test]
    fn flood_family_and_wildcard() {
        let mut map = ChanSettings::defaults();
        assert!(matches!(
            ChanSettings::apply(&mut map, "flood-chan", "5:10"),
            SettingOutcome::Applied
        ));
        assert_eq!(
            flood_setting(&map, "flood-chan"),
            FloodSpec { count: 5, secs: 10 }
        );
        // Bare number ⇒ 1s window.
        assert!(matches!(
            ChanSettings::apply(&mut map, "flood-join", "3"),
            SettingOutcome::Applied
        ));
        assert_eq!(
            flood_setting(&map, "flood-join"),
            FloodSpec { count: 3, secs: 1 }
        );
        // Wildcard sets every key.
        assert!(matches!(
            ChanSettings::apply(&mut map, "flood-*", "9:2"),
            SettingOutcome::AppliedAllFloods
        ));
        for (key, _) in FLOOD_KEYS {
            assert_eq!(
                flood_setting(&map, key),
                FloodSpec { count: 9, secs: 2 },
                "{key}"
            );
        }
        // Unknown flood-x is swallowed.
        assert!(matches!(
            ChanSettings::apply(&mut map, "flood-future", "1:1"),
            SettingOutcome::Ignored
        ));
    }

    #[test]
    fn default_pseudo_channel_inheritance() {
        let mut default = ChanSettings::defaults();
        ChanSettings::apply(&mut default, "topic", "net topic");
        let mut channel = ChanSettings::defaults();
        ChanSettings::apply(&mut channel, "limit", "40");
        ChanSettings::inherit(&mut channel, &default);
        assert_eq!(channel.get("limit").map(String::as_str), Some("40"));
        assert_eq!(channel.get("topic").map(String::as_str), Some("net topic"));
    }

    #[test]
    fn topic_brace_rewrite() {
        let mut map = ChanSettings::defaults();
        ChanSettings::apply(&mut map, "topic", "{hello}");
        assert_eq!(map.get("topic").map(String::as_str), Some("[hello]"));
    }
}
