//! The `s` share envelope (docs/ARCHITECTURE.md §8.3): one tandem
//! frame (`s <sub> <args...>`) per state mutation, wraith's
//! sub-command set. Free-text fields (reasons, info lines) are
//! percent-encoded so every argument stays whitespace-free (the
//! tandem codec contract).

use thiserror::Error;

use crate::doc::{ChanUserRec, Channel, Flags, Mask, MaskKind, StateDocument, UserRecord};

/// A share delta: one hub-side mutation, replayable on leaves.
/// Argument orders are modernized (absolute timestamps, explicit
/// fields) but the sub-command letters are wraith's, so the wire
/// reads familiar to wraith operators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareDelta {
    /// `s n [-]handle host pass flags` — user/bot created.
    NewUser {
        bot: bool,
        handle: String,
        hostmask: String,
        /// Argon2id PHC string (or "none").
        password: String,
        /// Flag letters (wraith order).
        flags: String,
    },
    /// `s k handle` — user deleted.
    KillUser {
        handle: String,
    },
    /// `s h old new` — handle renamed.
    ChangeHandle {
        old: String,
        new: String,
    },
    /// `s a handle key value` — SET/botset entry changed.
    SetEntry {
        handle: String,
        key: String,
        value: String,
    },
    /// `s c handle key value` — record entry changed (comment, OS
    /// info, console…; generic key-value on the user record).
    RecordEntry {
        handle: String,
        key: String,
        value: String,
    },
    /// `s +h handle host` / `s -h handle host`.
    AddHost {
        handle: String,
        host: String,
    },
    DelHost {
        handle: String,
        host: String,
    },
    /// `s +cr handle chan [flags]` / `s -cr handle chan` — channel
    /// access granted/revoked.
    AddChanAccess {
        handle: String,
        chan: String,
        flags: String,
    },
    DelChanAccess {
        handle: String,
        chan: String,
    },
    /// `s chchinfo handle chan info` — per-channel info line.
    ChanInfo {
        handle: String,
        chan: String,
        info: String,
    },
    /// `s +m kind pattern expires creator reason` / `s -m kind pattern`
    /// — global mask (ignore) add/remove.
    AddIgnore {
        mask: Mask,
    },
    DelIgnore {
        pattern: String,
    },
    /// `s +mc kind pattern expires sticky creator reason chan` /
    /// `s -mc kind pattern chan` — channel mask add/remove.
    AddChanMask {
        chan: String,
        mask: Mask,
    },
    DelChanMask {
        chan: String,
        kind: MaskKind,
        pattern: String,
    },
    /// `s ms kind pattern sticky [chan]` — sticky flag toggled.
    SetMaskSticky {
        chan: Option<String>,
        kind: MaskKind,
        pattern: String,
        sticky: bool,
    },
    /// `s cset chan key value` — channel setting changed.
    ChannelSetting {
        chan: String,
        key: String,
        value: String,
    },
}

/// Envelope-level errors: never fatal for a link (drop + alarm).
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum ShareError {
    #[error("not an `s` envelope frame")]
    NotShare,
    #[error("unknown share sub-command `{0}`")]
    UnknownSub(String),
    #[error("share `{sub}` needs at least {want} argument(s), got {got}")]
    TooFewArgs {
        sub: String,
        want: usize,
        got: usize,
    },
    #[error("bad argument {index} in share `{sub}`: {detail}")]
    BadArg {
        sub: String,
        index: usize,
        detail: String,
    },
}

/// Percent-encode free text for a single whitespace-free argument.
pub fn encode_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '%' => out.push_str("%25"),
            ' ' => out.push_str("%20"),
            '\t' => out.push_str("%09"),
            '\n' | '\r' => out.push_str("%20"),
            c => out.push(c),
        }
    }
    out
}

/// Decode a percent-encoded argument; invalid escapes pass through
/// verbatim (tolerant reader, never fails).
pub fn decode_text(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len());
    let mut chars = arg.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let hex: String = chars.by_ref().take(2).collect();
        match hex.as_str() {
            "25" => out.push('%'),
            "20" => out.push(' '),
            "09" => out.push('\t'),
            // Unknown escape: keep the raw characters untouched.
            _ => {
                out.push('%');
                out.push_str(&hex);
            }
        }
    }
    out
}

fn mask_args(mask: &Mask, out: &mut Vec<String>) {
    out.push(mask.kind.as_char().to_string());
    out.push(mask.pattern.clone());
    out.push(
        mask.expires
            .map(|ts| ts.to_string())
            .unwrap_or_else(|| "0".to_string()),
    );
    out.push(mask.creator.clone());
    out.push(encode_text(&mask.reason));
}

fn parse_mask(sub: &str, args: &[String], sticky: bool) -> Result<Mask, ShareError> {
    if args.len() < 5 {
        return Err(ShareError::TooFewArgs {
            sub: sub.to_string(),
            want: 5,
            got: args.len(),
        });
    }
    let kind = MaskKind::from_char(
        args.first()
            .and_then(|arg| arg.chars().next())
            .unwrap_or('?'),
    )
    .ok_or_else(|| ShareError::BadArg {
        sub: sub.to_string(),
        index: 0,
        detail: format!(
            "unknown mask kind `{}`",
            args.first().unwrap_or(&String::new())
        ),
    })?;
    let expires = args
        .get(2)
        .and_then(|arg| arg.parse::<u64>().ok())
        .filter(|ts| *ts != 0);
    Ok(Mask {
        kind,
        pattern: args.get(1).cloned().unwrap_or_default(),
        expires,
        sticky,
        reason: decode_text(args.get(4).map(String::as_str).unwrap_or("")),
        creator: args.get(3).cloned().unwrap_or_default(),
    })
}

impl ShareDelta {
    /// Render as the argument list of a tandem `s` frame.
    pub fn args(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self {
            ShareDelta::NewUser {
                bot,
                handle,
                hostmask,
                password,
                flags,
            } => {
                out.push("n".to_string());
                let mut h = String::new();
                if *bot {
                    h.push('-');
                }
                h.push_str(handle);
                out.push(h);
                out.push(if hostmask.is_empty() {
                    "none".to_string()
                } else {
                    hostmask.clone()
                });
                out.push(if password.is_empty() {
                    "none".to_string()
                } else {
                    password.clone()
                });
                out.push(flags.clone());
            }
            ShareDelta::KillUser { handle } => {
                out.push("k".to_string());
                out.push(handle.clone());
            }
            ShareDelta::ChangeHandle { old, new } => {
                out.push("h".to_string());
                out.push(old.clone());
                out.push(new.clone());
            }
            ShareDelta::SetEntry { handle, key, value } => {
                out.push("a".to_string());
                out.push(handle.clone());
                out.push(key.clone());
                out.push(encode_text(value));
            }
            ShareDelta::RecordEntry { handle, key, value } => {
                out.push("c".to_string());
                out.push(handle.clone());
                out.push(key.clone());
                out.push(encode_text(value));
            }
            ShareDelta::AddHost { handle, host } => {
                out.push("+h".to_string());
                out.push(handle.clone());
                out.push(host.clone());
            }
            ShareDelta::DelHost { handle, host } => {
                out.push("-h".to_string());
                out.push(handle.clone());
                out.push(host.clone());
            }
            ShareDelta::AddChanAccess {
                handle,
                chan,
                flags,
            } => {
                out.push("+cr".to_string());
                out.push(handle.clone());
                out.push(chan.clone());
                out.push(flags.clone());
            }
            ShareDelta::DelChanAccess { handle, chan } => {
                out.push("-cr".to_string());
                out.push(handle.clone());
                out.push(chan.clone());
            }
            ShareDelta::ChanInfo { handle, chan, info } => {
                out.push("chchinfo".to_string());
                out.push(handle.clone());
                out.push(chan.clone());
                out.push(encode_text(info));
            }
            ShareDelta::AddIgnore { mask } => {
                out.push("+i".to_string());
                mask_args(mask, &mut out);
            }
            ShareDelta::DelIgnore { pattern } => {
                out.push("-i".to_string());
                out.push(pattern.clone());
            }
            ShareDelta::AddChanMask { chan, mask } => {
                out.push("+mc".to_string());
                mask_args(mask, &mut out);
                out.push(if mask.sticky { "1" } else { "0" }.to_string());
                out.push(chan.clone());
            }
            ShareDelta::DelChanMask {
                chan,
                kind,
                pattern,
            } => {
                out.push("-mc".to_string());
                out.push(kind.as_char().to_string());
                out.push(pattern.clone());
                out.push(chan.clone());
            }
            ShareDelta::SetMaskSticky {
                chan,
                kind,
                pattern,
                sticky,
            } => {
                out.push("ms".to_string());
                out.push(kind.as_char().to_string());
                out.push(pattern.clone());
                out.push(if *sticky { "1" } else { "0" }.to_string());
                if let Some(chan) = chan {
                    out.push(chan.clone());
                }
            }
            ShareDelta::ChannelSetting { chan, key, value } => {
                out.push("cset".to_string());
                out.push(chan.clone());
                out.push(key.clone());
                out.push(encode_text(value));
            }
        }
        out
    }

    /// Parse the argument list of a tandem `s` frame (args[0] is the
    /// sub-command). Control markers (`!`, `rd`) are not deltas —
    /// they are handled by the sync engine and rejected here.
    pub fn parse(args: &[String]) -> Result<Self, ShareError> {
        let sub = args.first().map(String::as_str).unwrap_or("");
        let rest = args.get(1..).unwrap_or(args);
        let need = |want: usize| -> Result<(), ShareError> {
            if rest.len() < want {
                Err(ShareError::TooFewArgs {
                    sub: sub.to_string(),
                    want,
                    got: rest.len(),
                })
            } else {
                Ok(())
            }
        };
        let at = |i: usize| -> Result<&String, ShareError> {
            rest.get(i).ok_or_else(|| ShareError::TooFewArgs {
                sub: sub.to_string(),
                want: i.saturating_add(1),
                got: rest.len(),
            })
        };
        match sub {
            "n" => {
                need(4)?;
                let raw = at(0)?;
                let (bot, handle) = match raw.strip_prefix('-') {
                    Some(handle) if !handle.is_empty() => (true, handle.to_string()),
                    _ => (false, raw.clone()),
                };
                let host = at(1)?;
                Ok(ShareDelta::NewUser {
                    bot,
                    handle,
                    hostmask: if host == "none" {
                        String::new()
                    } else {
                        host.clone()
                    },
                    password: {
                        let pass = at(2)?;
                        if pass == "none" {
                            String::new()
                        } else {
                            pass.clone()
                        }
                    },
                    flags: at(3)?.clone(),
                })
            }
            "k" => {
                need(1)?;
                Ok(ShareDelta::KillUser {
                    handle: at(0)?.clone(),
                })
            }
            "h" => {
                need(2)?;
                Ok(ShareDelta::ChangeHandle {
                    old: at(0)?.clone(),
                    new: at(1)?.clone(),
                })
            }
            "a" => {
                need(3)?;
                Ok(ShareDelta::SetEntry {
                    handle: at(0)?.clone(),
                    key: at(1)?.clone(),
                    value: decode_text(at(2)?),
                })
            }
            "c" => {
                need(3)?;
                Ok(ShareDelta::RecordEntry {
                    handle: at(0)?.clone(),
                    key: at(1)?.clone(),
                    value: decode_text(at(2)?),
                })
            }
            "+h" => {
                need(2)?;
                Ok(ShareDelta::AddHost {
                    handle: at(0)?.clone(),
                    host: at(1)?.clone(),
                })
            }
            "-h" => {
                need(2)?;
                Ok(ShareDelta::DelHost {
                    handle: at(0)?.clone(),
                    host: at(1)?.clone(),
                })
            }
            "+cr" => {
                need(3)?;
                Ok(ShareDelta::AddChanAccess {
                    handle: at(0)?.clone(),
                    chan: at(1)?.clone(),
                    flags: at(2)?.clone(),
                })
            }
            "-cr" => {
                need(2)?;
                Ok(ShareDelta::DelChanAccess {
                    handle: at(0)?.clone(),
                    chan: at(1)?.clone(),
                })
            }
            "chchinfo" => {
                need(3)?;
                Ok(ShareDelta::ChanInfo {
                    handle: at(0)?.clone(),
                    chan: at(1)?.clone(),
                    info: decode_text(at(2)?),
                })
            }
            "+i" => Ok(ShareDelta::AddIgnore {
                mask: parse_mask(sub, rest, false)?,
            }),
            "-i" => {
                need(1)?;
                Ok(ShareDelta::DelIgnore {
                    pattern: at(0)?.clone(),
                })
            }
            "+mc" => {
                need(7)?;
                let mask_args = rest.get(..5).ok_or_else(|| ShareError::TooFewArgs {
                    sub: sub.to_string(),
                    want: 5,
                    got: rest.len(),
                })?;
                let mask = parse_mask(sub, mask_args, at(5)?.as_str() == "1")?;
                Ok(ShareDelta::AddChanMask {
                    chan: at(6)?.clone(),
                    mask,
                })
            }
            "-mc" => {
                need(3)?;
                let kind =
                    MaskKind::from_char(at(0)?.chars().next().unwrap_or('?')).ok_or_else(|| {
                        ShareError::BadArg {
                            sub: sub.to_string(),
                            index: 0,
                            detail: "unknown mask kind".to_string(),
                        }
                    })?;
                Ok(ShareDelta::DelChanMask {
                    chan: at(2)?.clone(),
                    kind,
                    pattern: at(1)?.clone(),
                })
            }
            "ms" => {
                need(3)?;
                let kind =
                    MaskKind::from_char(at(0)?.chars().next().unwrap_or('?')).ok_or_else(|| {
                        ShareError::BadArg {
                            sub: sub.to_string(),
                            index: 0,
                            detail: "unknown mask kind".to_string(),
                        }
                    })?;
                Ok(ShareDelta::SetMaskSticky {
                    chan: rest.get(3).cloned(),
                    kind,
                    pattern: at(1)?.clone(),
                    sticky: at(2)?.as_str() == "1",
                })
            }
            "cset" => {
                need(3)?;
                Ok(ShareDelta::ChannelSetting {
                    chan: at(0)?.clone(),
                    key: at(1)?.clone(),
                    value: decode_text(at(2)?),
                })
            }
            other => Err(ShareError::UnknownSub(other.to_string())),
        }
    }

    /// Apply the delta to a state document (leaf-side replica, or the
    /// hub replaying). Total function: unknown references are
    /// tolerated (created or ignored) — the hub is trusted by design.
    pub fn apply(&self, doc: &mut StateDocument) {
        match self {
            ShareDelta::NewUser {
                bot,
                handle,
                hostmask,
                password,
                flags,
            } => {
                let (bits, _) = Flags::parse(flags);
                let mut record = UserRecord {
                    email: format!("{handle}@bot.invalid"),
                    handle: handle.clone(),
                    bot: *bot,
                    flags: bits,
                    ..Default::default()
                };
                if !hostmask.is_empty() {
                    record.hostmasks.push(hostmask.clone());
                }
                if password != "none" && !password.is_empty() {
                    record.password_hash = Some(password.clone());
                }
                doc.users.insert(handle.clone(), record);
            }
            ShareDelta::KillUser { handle } => {
                doc.users.remove(handle);
            }
            ShareDelta::ChangeHandle { old, new } => {
                if let Some(mut record) = doc.users.remove(old) {
                    record.handle = new.clone();
                    doc.users.insert(new.clone(), record);
                }
            }
            ShareDelta::SetEntry { handle, key, value } => {
                if let Some(record) = doc.users.get_mut(handle) {
                    record.set.insert(key.clone(), value.clone());
                }
            }
            ShareDelta::RecordEntry { handle, key, value } => {
                if let Some(record) = doc.users.get_mut(handle) {
                    match key.as_str() {
                        "comment" => record.comment = Some(value.clone()),
                        "os" => record.os_info = Some(value.clone()),
                        "info" => {
                            record.info_lines.push(value.clone());
                        }
                        _ => {
                            record.set.insert(key.clone(), value.clone());
                        }
                    }
                }
            }
            ShareDelta::AddHost { handle, host } => {
                if let Some(record) = doc.users.get_mut(handle) {
                    if !record.hostmasks.iter().any(|existing| existing == host) {
                        record.hostmasks.push(host.clone());
                    }
                }
            }
            ShareDelta::DelHost { handle, host } => {
                if let Some(record) = doc.users.get_mut(handle) {
                    record.hostmasks.retain(|existing| existing != host);
                }
            }
            ShareDelta::AddChanAccess {
                handle,
                chan,
                flags,
            } => {
                let (bits, _) = Flags::parse(flags);
                let key = StateDocument::channel_key(chan);
                let channel = doc.channels.entry(key).or_insert_with(|| Channel {
                    dname: chan.clone(),
                    ..Default::default()
                });
                channel.chan_users.insert(
                    handle.clone(),
                    ChanUserRec {
                        handle: handle.clone(),
                        flags: bits,
                        ..Default::default()
                    },
                );
            }
            ShareDelta::DelChanAccess { handle, chan } => {
                let key = StateDocument::channel_key(chan);
                if let Some(channel) = doc.channels.get_mut(&key) {
                    channel.chan_users.remove(handle);
                }
            }
            ShareDelta::ChanInfo { handle, chan, info } => {
                let key = StateDocument::channel_key(chan);
                if let Some(member) = doc
                    .channels
                    .get_mut(&key)
                    .and_then(|channel| channel.chan_users.get_mut(handle))
                {
                    member.info = Some(info.clone());
                }
            }
            ShareDelta::AddIgnore { mask } => {
                doc.ignores
                    .retain(|existing| existing.pattern != mask.pattern);
                doc.ignores.push(mask.clone());
            }
            ShareDelta::DelIgnore { pattern } => {
                doc.ignores.retain(|existing| &existing.pattern != pattern);
            }
            ShareDelta::AddChanMask { chan, mask } => {
                let key = StateDocument::channel_key(chan);
                let channel = doc.channels.entry(key).or_insert_with(|| Channel {
                    dname: chan.clone(),
                    ..Default::default()
                });
                channel
                    .masks
                    .retain(|existing| existing.pattern != mask.pattern);
                channel.masks.push(mask.clone());
            }
            ShareDelta::DelChanMask {
                chan,
                kind,
                pattern,
            } => {
                let key = StateDocument::channel_key(chan);
                if let Some(channel) = doc.channels.get_mut(&key) {
                    channel
                        .masks
                        .retain(|existing| &existing.pattern != pattern || existing.kind != *kind);
                }
            }
            ShareDelta::SetMaskSticky {
                chan,
                kind,
                pattern,
                sticky,
            } => {
                let set_sticky = |masks: &mut Vec<Mask>| {
                    for existing in masks.iter_mut() {
                        if &existing.pattern == pattern && existing.kind == *kind {
                            existing.sticky = *sticky;
                        }
                    }
                };
                match chan {
                    Some(chan) => {
                        let key = StateDocument::channel_key(chan);
                        if let Some(channel) = doc.channels.get_mut(&key) {
                            set_sticky(&mut channel.masks);
                        }
                    }
                    None => set_sticky(&mut doc.ignores),
                }
            }
            ShareDelta::ChannelSetting { chan, key, value } => {
                let ckey = StateDocument::channel_key(chan);
                let channel = doc.channels.entry(ckey).or_insert_with(|| Channel {
                    dname: chan.clone(),
                    ..Default::default()
                });
                channel.settings.insert(key.clone(), value.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(delta: ShareDelta) -> ShareDelta {
        let args = delta.args();
        ShareDelta::parse(&args).unwrap_or_else(|err| panic!("parse failed: {err} for {delta:?}"))
    }

    fn sample_mask() -> Mask {
        Mask {
            kind: MaskKind::Ban,
            pattern: "*!*@evil.example.net".to_string(),
            expires: Some(1_900_000_000),
            sticky: false,
            reason: "spamming the channel".to_string(),
            creator: "owner".to_string(),
        }
    }

    #[test]
    fn roundtrip_every_variant() {
        let deltas = vec![
            ShareDelta::NewUser {
                bot: false,
                handle: "rewound".to_string(),
                hostmask: "*!*@shell1.example.net".to_string(),
                password: "$argon2id$v=19$m=65536".to_string(),
                flags: "anm".to_string(),
            },
            ShareDelta::NewUser {
                bot: true,
                handle: "soothed".to_string(),
                hostmask: String::new(),
                password: String::new(),
                flags: "b".to_string(),
            },
            ShareDelta::KillUser {
                handle: "x".to_string(),
            },
            ShareDelta::ChangeHandle {
                old: "a".to_string(),
                new: "b".to_string(),
            },
            ShareDelta::SetEntry {
                handle: "a".to_string(),
                key: "notify".to_string(),
                value: "join and part messages".to_string(),
            },
            ShareDelta::RecordEntry {
                handle: "a".to_string(),
                key: "comment".to_string(),
                value: "trusted since 2026".to_string(),
            },
            ShareDelta::AddHost {
                handle: "a".to_string(),
                host: "*!*@h".to_string(),
            },
            ShareDelta::DelHost {
                handle: "a".to_string(),
                host: "*!*@h".to_string(),
            },
            ShareDelta::AddChanAccess {
                handle: "a".to_string(),
                chan: "#efnet".to_string(),
                flags: "mov".to_string(),
            },
            ShareDelta::DelChanAccess {
                handle: "a".to_string(),
                chan: "#efnet".to_string(),
            },
            ShareDelta::ChanInfo {
                handle: "a".to_string(),
                chan: "#efnet".to_string(),
                info: "runs the trivia".to_string(),
            },
            ShareDelta::AddIgnore {
                mask: sample_mask(),
            },
            ShareDelta::DelIgnore {
                pattern: "*!*@evil.example.net".to_string(),
            },
            ShareDelta::AddChanMask {
                chan: "#efnet".to_string(),
                mask: sample_mask(),
            },
            ShareDelta::DelChanMask {
                chan: "#efnet".to_string(),
                kind: MaskKind::Ban,
                pattern: "*!*@evil.example.net".to_string(),
            },
            ShareDelta::SetMaskSticky {
                chan: Some("#efnet".to_string()),
                kind: MaskKind::Ban,
                pattern: "*!*@evil.example.net".to_string(),
                sticky: true,
            },
            ShareDelta::ChannelSetting {
                chan: "#efnet".to_string(),
                key: "flood-chan".to_string(),
                value: "10 lines".to_string(),
            },
        ];
        for delta in deltas {
            let back = roundtrip(delta.clone());
            assert_eq!(delta, back);
        }
    }

    #[test]
    fn text_encoding_roundtrip() {
        assert_eq!(
            encode_text("spamming the channel"),
            "spamming%20the%20channel"
        );
        assert_eq!(encode_text("100% done"), "100%25%20done");
        assert_eq!(
            decode_text("spamming%20the%20channel"),
            "spamming the channel"
        );
        assert_eq!(decode_text("100%25%20done"), "100% done");
        // Tolerant: invalid escapes pass through.
        assert_eq!(decode_text("a%2b"), "a%2b");
    }

    #[test]
    fn apply_mutates_replica() {
        let mut doc = StateDocument::empty();
        roundtrip(ShareDelta::NewUser {
            bot: false,
            handle: "rewound".to_string(),
            hostmask: "*!*@h".to_string(),
            password: "$phc".to_string(),
            flags: "an".to_string(),
        })
        .apply(&mut doc);
        assert!(doc.user("rewound").is_some());
        assert!(doc.user("rewound").unwrap().has_flags(Flags::OWNER));

        roundtrip(ShareDelta::AddChanAccess {
            handle: "rewound".into(),
            chan: "#EFnet".into(),
            flags: "mo".into(),
        })
        .apply(&mut doc);
        let channel = doc.channels.get("#efnet").expect("channel created");
        assert!(channel.chan_users.contains_key("rewound"));

        roundtrip(ShareDelta::AddChanMask {
            chan: "#EFnet".into(),
            mask: sample_mask(),
        })
        .apply(&mut doc);
        assert_eq!(doc.channels.get("#efnet").unwrap().masks.len(), 1);
        assert_eq!(
            doc.channels
                .get("#efnet")
                .unwrap()
                .masks
                .first()
                .unwrap()
                .reason,
            "spamming the channel"
        );
    }

    #[test]
    fn parse_errors_are_typed() {
        assert!(matches!(
            ShareDelta::parse(&["zzz".to_string()]),
            Err(ShareError::UnknownSub(_))
        ));
        assert!(matches!(
            ShareDelta::parse(&["k".to_string()]),
            Err(ShareError::TooFewArgs { .. })
        ));
        assert!(matches!(
            ShareDelta::parse(&[]),
            Err(ShareError::UnknownSub(_))
        ));
    }
}
