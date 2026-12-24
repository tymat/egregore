//! User, flag, and access-control operations on the state document
//! (openspec change `add-users-and-flags`; wraith `src/flags.cc`,
//! `src/userrec.cc` parity): implication and sanity rules, grant
//! authorization, per-channel flags, private-channel isolation,
//! level-based visibility, notes, deflag automation, `su`, groups,
//! bot records, and the permanent master admin protections.

use egregore_core::mask;
use thiserror::Error;

use crate::doc::{ChanUserRec, Channel, Flags, Note, StateDocument, UserRecord};

/// Maximum note length (wraith parity).
pub const NOTE_MAX: usize = 450;

/// The default bot group.
pub const DEFAULT_GROUP: &str = "main";

/// Operation errors: typed rejections surfaced to the operator (web
/// UI / console), never panics.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum UsersError {
    #[error("handle `{0}` does not exist")]
    NoSuchUser(String),
    #[error("e-mail `{0}` is already in use")]
    EmailTaken(String),
    #[error("handle `{0}` already exists")]
    HandleTaken(String),
    #[error("channel `{0}` does not exist")]
    NoSuchChannel(String),
    #[error("invalid handle `{0}`")]
    BadHandle(String),
    #[error("invalid e-mail `{0}`")]
    BadEmail(String),
    #[error("invalid hostmask `{0}`")]
    BadHostmask(String),
    #[error("flag conflict: {0}")]
    FlagConflict(String),
    #[error("not authorized: {0}")]
    NotAuthorized(String),
    #[error("the permanent master admin cannot be {0}")]
    PermanentAdmin(String),
    #[error("su cannot be nested")]
    SuNested,
    #[error("note exceeds the {NOTE_MAX}-character cap ({0} bytes)")]
    NoteTooLong(usize),
}

/// A syntactically valid e-mail: one `@`, non-empty local and domain
/// with a dot in the domain.
pub fn valid_email(email: &str) -> bool {
    match email.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !email.chars().any(|c| c.is_whitespace())
        }
        None => false,
    }
}

/// A usable hostmask: contains `@` (or is a bare CIDR), no spaces.
pub fn valid_hostmask(mask: &str) -> bool {
    !mask.is_empty() && !mask.chars().any(|c| c.is_whitespace()) && mask.contains('@')
}

// ---------------------------------------------------------------------
// Flag rules (wraith flags.cc parity, rejection semantics per spec)
// ---------------------------------------------------------------------

/// Bits that make no sense on a bot record.
const USER_ONLY_MASK: u64 =
    Flags::ADMIN | Flags::OWNER | Flags::MASTER | Flags::PARTY | Flags::HUBA | Flags::CHUBA;

/// Bits that only belong on bots (wraith strips these for humans;
/// `B` backup is allowed on either).
const BOT_ONLY_MASK: u64 =
    Flags::CHANHUB | Flags::FLOODBOT | Flags::UPDATEHUB | Flags::DOLIMIT | Flags::DOVOICE;

/// Grant-time sanity violations (wraith silently strips these; the
/// egregore spec rejects the grant with an explanation).
pub fn sanity_violations(is_bot: bool, flags: u64) -> Vec<String> {
    let mut problems = Vec::new();
    if is_bot && flags & USER_ONLY_MASK != 0 {
        problems.push(format!(
            "user-level flags `{}` cannot be set on a bot",
            Flags::render(flags & USER_ONLY_MASK)
        ));
    }
    if !is_bot && flags & BOT_ONLY_MASK != 0 {
        problems.push(format!(
            "bot-only flags `{}` cannot be set on a human account",
            Flags::render(flags & BOT_ONLY_MASK)
        ));
    }
    if flags & Flags::OP != 0 && flags & Flags::DEOP != 0 {
        problems.push("`o` (op) and `d` (never-op) are contradictory".to_string());
    }
    if flags & Flags::AUTOOP != 0 && flags & Flags::DEOP != 0 {
        problems.push("`O` (auto-op) and `d` (never-op) are contradictory".to_string());
    }
    if flags & Flags::VOICE != 0 && flags & Flags::QUIET != 0 {
        problems.push("`v` (voice) and `q` (quiet) are contradictory".to_string());
    }
    problems
}

/// Implication closure: `a→n→m→o`, `i→j`, `O→o` (wraith
/// sanity_check's additive part).
pub fn apply_implications(flags: u64) -> u64 {
    let mut out = flags;
    if out & Flags::ADMIN != 0 {
        out |= Flags::OWNER | Flags::HUBA | Flags::PARTY;
    }
    if out & Flags::HUBA != 0 {
        out |= Flags::CHUBA;
    }
    if out & Flags::OWNER != 0 {
        out |= Flags::MASTER;
    }
    if out & Flags::MASTER != 0 {
        out |= Flags::OP;
    }
    if out & Flags::AUTOOP != 0 {
        out |= Flags::OP;
    }
    out
}

/// Global privilege level for visibility/grant hierarchy:
/// admin 4 > owner 3 > master 2 > op 1 > none 0.
pub fn global_level(flags: u64) -> u8 {
    if flags & Flags::ADMIN != 0 {
        4
    } else if flags & Flags::OWNER != 0 {
        3
    } else if flags & Flags::MASTER != 0 {
        2
    } else if flags & Flags::OP != 0 {
        1
    } else {
        0
    }
}

/// Channel-scoped level: owner 3 > master 2 > op 1 > none 0.
pub fn channel_level(flags: u64) -> u8 {
    if flags & Flags::OWNER != 0 {
        3
    } else if flags & Flags::MASTER != 0 {
        2
    } else if flags & Flags::OP != 0 {
        1
    } else {
        0
    }
}

/// Per-channel sanity: global-only and bot-only bits are rejected,
/// contradictions rejected, `n→m→o` implications applied.
pub fn chan_flags_check(is_bot: bool, flags: u64) -> Result<u64, UsersError> {
    // Channel-scoped n/m are meaningful here; only a/i/j/p/u are
    // rejected as global-only.
    let global_only = Flags::ADMIN | Flags::PARTY | Flags::HUBA | Flags::CHUBA | Flags::UPDATEHUB;
    let mut problems = Vec::new();
    if flags & global_only != 0 {
        problems.push(format!(
            "global-only flags `{}` are invalid per-channel",
            Flags::render(flags & global_only)
        ));
    }
    if !is_bot && flags & BOT_ONLY_MASK != 0 {
        problems.push(format!(
            "bot-only flags `{}` cannot be set on a human account",
            Flags::render(flags & BOT_ONLY_MASK)
        ));
    }
    if flags & Flags::OP != 0 && flags & Flags::DEOP != 0 {
        problems.push("`o` and `d` are contradictory".to_string());
    }
    if flags & Flags::AUTOOP != 0 && flags & Flags::DEOP != 0 {
        problems.push("`O` and `d` are contradictory".to_string());
    }
    if flags & Flags::VOICE != 0 && flags & Flags::QUIET != 0 {
        problems.push("`v` and `q` are contradictory".to_string());
    }
    if !problems.is_empty() {
        return Err(UsersError::FlagConflict(problems.join("; ")));
    }
    let mut out = flags;
    if out & Flags::OWNER != 0 {
        out |= Flags::MASTER;
    }
    if out & Flags::MASTER != 0 {
        out |= Flags::OP;
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Grant / visibility authorization
// ---------------------------------------------------------------------

/// Whether `actor` may grant `new_flags` on the target: admins grant
/// anything; owners up to owner; everyone else only bits they hold,
/// and never on a record at or above their own level (unless admin).
pub fn grant_authorized(
    actor: &UserRecord,
    target_current: Option<&UserRecord>,
    new_flags: u64,
) -> Result<(), UsersError> {
    if actor.flags & Flags::ADMIN != 0 {
        return Ok(());
    }
    let actor_level = global_level(actor.flags);
    if let Some(target) = target_current {
        if global_level(target.flags) >= actor_level && target.handle != actor.handle {
            return Err(UsersError::NotAuthorized(format!(
                "you cannot modify `{}` — their level is not below yours",
                target.handle
            )));
        }
    }
    if actor.flags & Flags::OWNER != 0 {
        if new_flags & Flags::ADMIN != 0 {
            return Err(UsersError::NotAuthorized(
                "only an admin may grant the `a` flag".to_string(),
            ));
        }
        return Ok(());
    }
    let missing = new_flags & !actor.flags & !Flags::PERMANENT;
    if missing != 0 {
        return Err(UsersError::NotAuthorized(format!(
            "you cannot grant flags you do not hold: `{}`",
            Flags::render(missing)
        )));
    }
    Ok(())
}

/// Level-based visibility (whois restriction parity): a viewer sees
/// records at or below their own level.
pub fn can_view_record(viewer: &UserRecord, target: &UserRecord) -> bool {
    viewer.flags & Flags::ADMIN != 0
        || viewer.handle == target.handle
        || global_level(viewer.flags) >= global_level(target.flags)
}

// ---------------------------------------------------------------------
// Document operations
// ---------------------------------------------------------------------

/// Parameters for [`add_user`].
pub struct NewUser<'a> {
    pub email: &'a str,
    pub handle: &'a str,
    pub password_hash: Option<&'a str>,
    pub flags: u64,
    pub is_bot: bool,
    pub now: u64,
}

/// Create a user. Emails are unique and case-normalized; handles
/// unique.
pub fn add_user(
    doc: &mut StateDocument,
    actor: &UserRecord,
    new: NewUser<'_>,
) -> Result<String, UsersError> {
    let NewUser {
        email,
        handle,
        password_hash,
        flags,
        is_bot,
        now,
    } = new;
    if !valid_email(email) {
        return Err(UsersError::BadEmail(email.to_string()));
    }
    if !crate::doc::valid_handle(handle) {
        return Err(UsersError::BadHandle(handle.to_string()));
    }
    if doc.user_by_email(email).is_some() {
        return Err(UsersError::EmailTaken(email.to_ascii_lowercase()));
    }
    if doc.users.contains_key(handle) {
        return Err(UsersError::HandleTaken(handle.to_string()));
    }
    grant_authorized(actor, None, flags & !Flags::PERMANENT)?;
    let problems = sanity_violations(is_bot, flags);
    if !problems.is_empty() {
        return Err(UsersError::FlagConflict(problems.join("; ")));
    }
    let flags = apply_implications(flags);
    let record = UserRecord {
        email: email.to_ascii_lowercase(),
        handle: handle.to_string(),
        bot: is_bot,
        flags,
        password_hash: password_hash.map(str::to_string),
        added: (now, actor.handle.clone()),
        ..Default::default()
    };
    doc.users.insert(handle.to_string(), record);
    doc.audit(crate::doc::AuditEntry {
        ts: now,
        actor: actor.handle.clone(),
        action: "user-add".to_string(),
        target: handle.to_string(),
        source: "-".to_string(),
    });
    Ok(handle.to_string())
}

/// Delete a user; the permanent master admin is undeletable.
pub fn del_user(
    doc: &mut StateDocument,
    actor: &UserRecord,
    handle: &str,
    now: u64,
) -> Result<(), UsersError> {
    let target = doc
        .users
        .get(handle)
        .cloned()
        .ok_or_else(|| UsersError::NoSuchUser(handle.to_string()))?;
    grant_authorized(actor, Some(&target), 0)?;
    if target.flags & Flags::PERMANENT != 0 {
        return Err(UsersError::PermanentAdmin("deleted".to_string()));
    }
    doc.users.remove(handle);
    // Channel memberships go with the record.
    for channel in doc.channels.values_mut() {
        channel.chan_users.remove(handle);
    }
    doc.audit(crate::doc::AuditEntry {
        ts: now,
        actor: actor.handle.clone(),
        action: "user-del".to_string(),
        target: handle.to_string(),
        source: "-".to_string(),
    });
    Ok(())
}

/// Change global flags on a user. Sanity violations reject the grant;
/// implications are applied; the permanent admin cannot drop below
/// owner.
pub fn chflags(
    doc: &mut StateDocument,
    actor: &UserRecord,
    handle: &str,
    new_flags: u64,
    now: u64,
) -> Result<u64, UsersError> {
    let target = doc
        .users
        .get(handle)
        .cloned()
        .ok_or_else(|| UsersError::NoSuchUser(handle.to_string()))?;
    let requested = new_flags & !Flags::PERMANENT;
    grant_authorized(actor, Some(&target), requested)?;
    let problems = sanity_violations(target.bot, requested);
    if !problems.is_empty() {
        return Err(UsersError::FlagConflict(problems.join("; ")));
    }
    let mut flags = apply_implications(requested);
    if target.flags & Flags::PERMANENT != 0 && flags & Flags::OWNER == 0 {
        return Err(UsersError::PermanentAdmin(
            "reduced below owner flags".to_string(),
        ));
    }
    if target.flags & Flags::PERMANENT != 0 {
        flags |= Flags::PERMANENT | Flags::OWNER | Flags::MASTER;
    }
    if let Some(record) = doc.users.get_mut(handle) {
        record.flags = flags;
        record.modified = Some((now, actor.handle.clone()));
    }
    doc.audit(crate::doc::AuditEntry {
        ts: now,
        actor: actor.handle.clone(),
        action: "user-chflags".to_string(),
        target: format!("{handle} -> {}", Flags::render(flags)),
        source: "-".to_string(),
    });
    Ok(flags)
}

/// Rename a handle net-wide (canonical id is admin-renameable).
pub fn rename_handle(
    doc: &mut StateDocument,
    actor: &UserRecord,
    old: &str,
    new: &str,
    now: u64,
) -> Result<(), UsersError> {
    if !crate::doc::valid_handle(new) {
        return Err(UsersError::BadHandle(new.to_string()));
    }
    let target = doc
        .users
        .get(old)
        .cloned()
        .ok_or_else(|| UsersError::NoSuchUser(old.to_string()))?;
    grant_authorized(actor, Some(&target), target.flags)?;
    if doc.users.contains_key(new) {
        return Err(UsersError::HandleTaken(new.to_string()));
    }
    let mut record = doc.users.remove(old).unwrap_or_default();
    record.handle = new.to_string();
    doc.users.insert(new.to_string(), record);
    // Re-key channel memberships.
    for channel in doc.channels.values_mut() {
        if let Some(member) = channel.chan_users.remove(old) {
            channel.chan_users.insert(new.to_string(), member);
        }
    }
    doc.audit(crate::doc::AuditEntry {
        ts: now,
        actor: actor.handle.clone(),
        action: "user-rename".to_string(),
        target: format!("{old} -> {new}"),
        source: "-".to_string(),
    });
    Ok(())
}

/// Add a hostmask to a user (self-service for own record; ops for
/// others below their level).
pub fn add_hostmask(
    doc: &mut StateDocument,
    actor: &UserRecord,
    handle: &str,
    hostmask: &str,
    now: u64,
) -> Result<(), UsersError> {
    let normalized = mask::normalize_mask(hostmask);
    if !valid_hostmask(&normalized) {
        return Err(UsersError::BadHostmask(hostmask.to_string()));
    }
    let target = doc
        .users
        .get(handle)
        .cloned()
        .ok_or_else(|| UsersError::NoSuchUser(handle.to_string()))?;
    if actor.handle != target.handle {
        grant_authorized(actor, Some(&target), target.flags & !Flags::PERMANENT)?;
    }
    if let Some(record) = doc.users.get_mut(handle) {
        if !record.hostmasks.iter().any(|m| m == &normalized) {
            record.hostmasks.push(normalized);
            record.modified = Some((now, actor.handle.clone()));
        }
    }
    Ok(())
}

/// Recognize a full IRC userhost against all users' hostmasks;
/// best-match scoring decides. Returns the owning handle.
pub fn recognize(doc: &StateDocument, userhost: &str) -> Option<String> {
    let mut best: (usize, String) = (0, String::new());
    let mut found = false;
    for record in doc.users.values() {
        for hostmask in &record.hostmasks {
            if let Some(score) = mask::mask_match(hostmask, userhost) {
                if !found || score > best.0 {
                    best = (score, record.handle.clone());
                    found = true;
                }
            }
        }
    }
    if found {
        Some(best.1)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// Per-channel flags and private channels
// ---------------------------------------------------------------------

/// Grant per-channel flags to a user on a channel.
pub fn chchan_flags(
    doc: &mut StateDocument,
    actor: &UserRecord,
    handle: &str,
    chan: &str,
    new_flags: u64,
    now: u64,
) -> Result<u64, UsersError> {
    let target = doc
        .users
        .get(handle)
        .cloned()
        .ok_or_else(|| UsersError::NoSuchUser(handle.to_string()))?;
    // Channel ops may grant within their channel, not above their own
    // channel flags; global ops bypass.
    let actor_chan_flags = doc
        .channels
        .get(&StateDocument::channel_key(chan))
        .and_then(|channel| channel.chan_users.get(&actor.handle))
        .map(|member| member.flags)
        .unwrap_or(0);
    let actor_global = actor.flags;
    let is_channel_op = actor_global & (Flags::ADMIN | Flags::OWNER | Flags::MASTER) != 0
        || channel_level(actor_chan_flags) >= 1;
    if !is_channel_op {
        return Err(UsersError::NotAuthorized(format!(
            "you are not an operator on {chan}"
        )));
    }
    if actor_global & (Flags::ADMIN | Flags::OWNER | Flags::MASTER) == 0 {
        // Plain channel op: cannot touch records above their channel
        // level, cannot grant bits they lack.
        let target_current = doc
            .channels
            .get(&StateDocument::channel_key(chan))
            .and_then(|channel| channel.chan_users.get(handle))
            .map(|member| member.flags)
            .unwrap_or(0);
        if channel_level(target_current) >= channel_level(actor_chan_flags)
            && handle != actor.handle
        {
            return Err(UsersError::NotAuthorized(
                "target is at or above your channel level".to_string(),
            ));
        }
        // Voice is a commodity any channel op manages (spec:
        // delegated administration includes voice assignments);
        // every other bit must be held to be grantable.
        let missing = new_flags & !actor_chan_flags & !Flags::VOICE;
        if missing != 0 {
            return Err(UsersError::NotAuthorized(format!(
                "you cannot grant per-channel flags you do not hold: `{}`",
                Flags::render(missing)
            )));
        }
    }
    let checked = chan_flags_check(target.bot, new_flags)?;
    let key = StateDocument::channel_key(chan);
    let channel = doc.channels.entry(key).or_insert_with(|| Channel {
        dname: chan.to_string(),
        ..Default::default()
    });
    channel.chan_users.insert(
        handle.to_string(),
        ChanUserRec {
            handle: handle.to_string(),
            flags: checked,
            ..Default::default()
        },
    );
    doc.audit(crate::doc::AuditEntry {
        ts: now,
        actor: actor.handle.clone(),
        action: "chan-chflags".to_string(),
        target: format!("{handle} on {chan}: {}", Flags::render(checked)),
        source: "-".to_string(),
    });
    Ok(checked)
}

/// Whether a channel is private (`+private` channel flag).
pub fn channel_is_private(channel: &Channel) -> bool {
    channel.settings.get("private").map(String::as_str) == Some("1")
}

/// Whether `user` may see a channel's existence/settings/membership:
/// channel ops and global masters+ always; others never on private
/// channels.
pub fn can_view_channel(_doc: &StateDocument, user: &UserRecord, channel: &Channel) -> bool {
    if !channel_is_private(channel) {
        return true;
    }
    if user.flags & (Flags::ADMIN | Flags::OWNER | Flags::MASTER) != 0 {
        return true;
    }
    channel
        .chan_users
        .get(&user.handle)
        .map(|member| channel_level(member.flags) >= 1)
        .unwrap_or(false)
}

// ---------------------------------------------------------------------
// Bot records / link peers
// ---------------------------------------------------------------------

/// Ensure a bot record exists for `nick` (enrollment step): bots
/// with global op — the link gate requires it — hub level 999 (leaf).
/// Returns true when a record was created.
pub fn ensure_bot_record(document: &mut StateDocument, nick: &str, now: u64) -> bool {
    if document.users.contains_key(nick) {
        return false;
    }
    let flags = apply_implications(Flags::OP | Flags::CHANHUB);
    let record = UserRecord {
        email: format!("{nick}@bot.invalid"),
        handle: nick.to_string(),
        nicks: vec![nick.to_string()],
        bot: true,
        flags,
        added: (now, "enroll".to_string()),
        hub_level: 999,
        ..Default::default()
    };
    document.users.insert(nick.to_string(), record);
    document.audit(crate::doc::AuditEntry {
        ts: now,
        actor: "enroll".to_string(),
        action: "bot-add".to_string(),
        target: nick.to_string(),
        source: "-".to_string(),
    });
    true
}

/// Whether a bot record may act as a link peer: bots only, and they
/// must hold global op (`+o`) — wraith rejected non-`+o` bots
/// (`src/dcc.cc:229`).
pub fn link_peer_allowed(record: &UserRecord) -> bool {
    record.bot && record.flags & Flags::OP != 0
}

/// All handles in a group (bots default to `main`).
pub fn group_members(doc: &StateDocument, group: &str) -> Vec<String> {
    doc.users
        .values()
        .filter(|record| {
            let groups = if record.groups.is_empty() && record.bot {
                &[DEFAULT_GROUP.to_string()] as &[String]
            } else {
                record.groups.as_slice()
            };
            groups.iter().any(|g| g == group)
        })
        .map(|record| record.handle.clone())
        .collect()
}

/// Whether a record belongs to a group.
pub fn in_group(record: &UserRecord, group: &str) -> bool {
    if record.groups.is_empty() && record.bot {
        return group == DEFAULT_GROUP;
    }
    record.groups.iter().any(|g| g == group)
}

// ---------------------------------------------------------------------
// Notes
// ---------------------------------------------------------------------

/// Queue a note (450-char cap; `via` optional channel addressing).
pub fn add_note(
    doc: &mut StateDocument,
    from: &str,
    to: &str,
    text: &str,
    via_chan: Option<&str>,
    now: u64,
) -> Result<(), UsersError> {
    if !doc.users.contains_key(to) {
        return Err(UsersError::NoSuchUser(to.to_string()));
    }
    if text.chars().count() > NOTE_MAX {
        return Err(UsersError::NoteTooLong(text.chars().count()));
    }
    doc.notes.push(Note {
        from: from.to_string(),
        to: to.to_string(),
        ts: now,
        text: via_chan
            .map(|chan| format!("[via {chan}] {text}"))
            .unwrap_or_else(|| text.to_string()),
    });
    Ok(())
}

/// List pending notes for a handle (oldest first).
pub fn list_notes<'a>(doc: &'a StateDocument, handle: &str) -> Vec<&'a Note> {
    doc.notes.iter().filter(|note| note.to == handle).collect()
}

/// Take (consume) a handle's notes on delivery.
pub fn take_notes(doc: &mut StateDocument, handle: &str) -> Vec<Note> {
    let taken: Vec<Note> = doc
        .notes
        .iter()
        .filter(|note| note.to == handle)
        .cloned()
        .collect();
    doc.notes.retain(|note| note.to != handle);
    taken
}

/// Drop notes older than `ttl` seconds.
pub fn expire_notes(doc: &mut StateDocument, now: u64, ttl: u64) -> usize {
    let cutoff = now.saturating_sub(ttl);
    let before = doc.notes.len();
    doc.notes.retain(|note| note.ts >= cutoff);
    before.saturating_sub(doc.notes.len())
}

// ---------------------------------------------------------------------
// Deflag automation
// ---------------------------------------------------------------------

/// Abuse events that trigger deflag automation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbuseEvent {
    BadCookie,
    ManualOp,
    MassDeop,
    MassOp,
    Revenge,
}

/// Channel deflag policy (stored as the channel setting `deflag`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeflagPolicy {
    Ignore,
    Deop,
    Kick,
    Delete,
    React,
}

impl DeflagPolicy {
    pub fn from_setting(value: &str) -> Self {
        match value {
            "deop" => DeflagPolicy::Deop,
            "kick" => DeflagPolicy::Kick,
            "delete" => DeflagPolicy::Delete,
            "react" => DeflagPolicy::React,
            _ => DeflagPolicy::Ignore,
        }
    }
}

/// The outcome of a deflag event: channel flags to strip and the IRC
/// action to take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeflagOutcome {
    pub strip_flags: u64,
    pub kick: bool,
    pub remove_access: bool,
}

/// Wraith-parity deflag table (mass deop/op strip ops; bad cookies
/// strip auto-op; revenge escalates). Pure function.
pub fn deflag_outcome(event: AbuseEvent, policy: DeflagPolicy) -> DeflagOutcome {
    let base = match event {
        AbuseEvent::BadCookie => DeflagOutcome {
            strip_flags: Flags::AUTOOP | Flags::OP,
            kick: false,
            remove_access: false,
        },
        AbuseEvent::ManualOp | AbuseEvent::MassOp => DeflagOutcome {
            strip_flags: Flags::AUTOOP,
            kick: false,
            remove_access: false,
        },
        AbuseEvent::MassDeop => DeflagOutcome {
            strip_flags: Flags::OP | Flags::AUTOOP,
            kick: false,
            remove_access: false,
        },
        AbuseEvent::Revenge => DeflagOutcome {
            strip_flags: Flags::AUTOOP | Flags::OP | Flags::VOICE,
            kick: false,
            remove_access: false,
        },
    };
    match policy {
        DeflagPolicy::Ignore => DeflagOutcome {
            strip_flags: 0,
            kick: false,
            remove_access: false,
        },
        DeflagPolicy::Deop => base,
        DeflagPolicy::Kick => DeflagOutcome { kick: true, ..base },
        DeflagPolicy::Delete => DeflagOutcome {
            strip_flags: u64::MAX,
            kick: true,
            remove_access: true,
        },
        DeflagPolicy::React => DeflagOutcome {
            strip_flags: base.strip_flags | Flags::AUTOOP | Flags::OP | Flags::VOICE | Flags::KICK,
            kick: true,
            remove_access: false,
        },
    }
}

/// Apply a deflag outcome to a channel member. Returns the stripped
/// flags, or `None` when access was removed entirely.
pub fn apply_deflag(
    doc: &mut StateDocument,
    chan: &str,
    handle: &str,
    outcome: &DeflagOutcome,
) -> Option<u64> {
    let key = StateDocument::channel_key(chan);
    let channel = doc.channels.get_mut(&key)?;
    if outcome.remove_access {
        channel.chan_users.remove(handle);
        return None;
    }
    let member = channel.chan_users.get_mut(handle)?;
    member.flags &= !outcome.strip_flags;
    Some(member.flags)
}

// ---------------------------------------------------------------------
// su (identity switch)
// ---------------------------------------------------------------------

/// Whether an `su` request is permitted: admins/owners switch
/// without a password; everyone else must supply the target's
/// password (verified against the Argon2id hash by the caller); su
/// never nests.
pub fn su_allowed(actor: &UserRecord, su_depth: u8) -> Result<bool, UsersError> {
    if su_depth > 0 {
        return Err(UsersError::SuNested);
    }
    Ok(actor.flags & (Flags::ADMIN | Flags::OWNER) != 0)
}

/// Verify an `su` password against the target record.
pub fn su_password_ok(target: &UserRecord, password: &str) -> bool {
    match &target.password_hash {
        Some(hash) => egregore_core::crypto::verify_password(password, hash).unwrap_or(false),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::StateDocument;

    fn admin() -> UserRecord {
        UserRecord {
            email: "admin@example.net".to_string(),
            handle: "admin".to_string(),
            flags: Flags::ADMIN | Flags::PERMANENT,
            ..Default::default()
        }
    }

    fn flags(letters: &str) -> u64 {
        Flags::parse(letters).0
    }

    fn doc_with_admin() -> StateDocument {
        let mut doc = StateDocument::empty();
        doc.users.insert("admin".to_string(), admin());
        doc
    }

    // ---- flag rules ----

    #[test]
    fn implications_cascade() {
        let bits = apply_implications(flags("a"));
        assert_eq!(Flags::render(bits), "anmopij");
        assert_eq!(Flags::render(apply_implications(flags("n"))), "nmo");
        assert_eq!(Flags::render(apply_implications(flags("O"))), "oO");
        assert_eq!(Flags::render(apply_implications(flags("i"))), "ij");
        assert_eq!(Flags::render(apply_implications(flags("m"))), "mo");
    }

    #[test]
    fn sanity_rejections() {
        // The spec scenario: `d` + `O` together rejected.
        let problems = sanity_violations(false, flags("dO"));
        assert!(
            problems.iter().any(|p| p.contains("contradictory")),
            "got {problems:?}"
        );
        assert!(sanity_violations(false, flags("od"))
            .iter()
            .any(|p| p.contains("contradictory")));
        assert!(sanity_violations(false, flags("vq"))
            .iter()
            .any(|p| p.contains("contradictory")));
        // Bot/user flag separation.
        assert!(!sanity_violations(true, flags("a")).is_empty());
        assert!(!sanity_violations(false, flags("c")).is_empty());
        assert!(
            sanity_violations(false, flags("B")).is_empty(),
            "backup allowed on users"
        );
        assert!(sanity_violations(true, flags("clyuBf")).is_empty());
        assert!(sanity_violations(false, flags("anmopijOkxw")).is_empty());
    }

    #[test]
    fn parse_handles_uppercase() {
        let (bits, unknown) = Flags::parse("aO");
        assert!(unknown.is_empty());
        assert_eq!(bits, Flags::ADMIN | Flags::AUTOOP);
        assert_eq!(Flags::render(bits), "aO");
        assert_eq!(Flags::bit('O'), Some(Flags::AUTOOP));
        assert_eq!(Flags::bit('o'), Some(Flags::OP));
        assert_eq!(Flags::bit('z'), None);
    }

    // ---- grants ----

    #[test]
    fn grant_authorization_levels() {
        let admin_rec = admin();
        let mut master = admin();
        master.handle = "master1".into();
        master.flags = apply_implications(flags("m"));
        let mut plebe = admin();
        plebe.handle = "plebe".into();
        plebe.flags = apply_implications(flags("p"));

        assert!(grant_authorized(&admin_rec, None, flags("anmop")).is_ok());
        assert!(grant_authorized(&master, None, flags("mo")).is_ok());
        assert!(grant_authorized(&master, None, flags("a")).is_err());
        assert!(grant_authorized(&plebe, None, flags("o")).is_err());
        assert!(grant_authorized(&plebe, None, flags("p")).is_ok());
        // Cannot act on records at or above own level.
        let target_admin = admin();
        assert!(grant_authorized(&master, Some(&target_admin), flags("o")).is_err());
        let target_plebe = plebe.clone();
        assert!(grant_authorized(&master, Some(&target_plebe), flags("o")).is_ok());
    }

    // ---- document ops ----

    #[test]
    fn add_delete_and_permanence() {
        let mut doc = doc_with_admin();
        let actor = admin();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "x@example.net",
                handle: "xuser",
                password_hash: None,
                flags: flags("o"),
                is_bot: false,
                now: 1,
            },
        )
        .unwrap();
        assert!(doc.user("xuser").is_some());
        assert_eq!(
            add_user(
                &mut doc,
                &actor,
                NewUser {
                    email: "X@example.net",
                    handle: "y",
                    password_hash: None,
                    flags: 0,
                    is_bot: false,
                    now: 1
                }
            ),
            Err(UsersError::EmailTaken("x@example.net".to_string()))
        );
        assert_eq!(
            add_user(
                &mut doc,
                &actor,
                NewUser {
                    email: "y@example.net",
                    handle: "xuser",
                    password_hash: None,
                    flags: 0,
                    is_bot: false,
                    now: 1
                }
            ),
            Err(UsersError::HandleTaken("xuser".to_string()))
        );
        assert!(add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "bad-email",
                handle: "z",
                password_hash: None,
                flags: 0,
                is_bot: false,
                now: 1
            }
        )
        .is_err());
        // Grant with contradictions rejected.
        assert!(add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "d@example.net",
                handle: "duser",
                password_hash: None,
                flags: flags("dO"),
                is_bot: false,
                now: 2
            }
        )
        .is_err());
        del_user(&mut doc, &actor, "xuser", 3).unwrap();
        assert!(doc.user("xuser").is_none());
        // The master admin is undeletable and cannot drop below owner.
        assert_eq!(
            del_user(&mut doc, &actor, "admin", 4),
            Err(UsersError::PermanentAdmin("deleted".to_string()))
        );
        assert_eq!(
            chflags(&mut doc, &actor, "admin", flags("o"), 5),
            Err(UsersError::PermanentAdmin(
                "reduced below owner flags".to_string()
            ))
        );
        let back = chflags(&mut doc, &actor, "admin", flags("n"), 6).unwrap();
        assert_eq!(back & Flags::PERMANENT, Flags::PERMANENT, "bit restored");
    }

    #[test]
    fn rename_rekeys_everywhere() {
        let mut doc = doc_with_admin();
        let actor = admin();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "r@example.net",
                handle: "old",
                password_hash: None,
                flags: flags("o"),
                is_bot: false,
                now: 1,
            },
        )
        .unwrap();
        chchan_flags(&mut doc, &actor, "old", "#efnet", flags("o"), 2).unwrap();
        rename_handle(&mut doc, &actor, "old", "new", 3).unwrap();
        assert!(doc.user("new").is_some());
        let channel = doc.channels.get("#efnet").unwrap();
        assert!(channel.chan_users.contains_key("new"));
        assert!(!channel.chan_users.contains_key("old"));
    }

    #[test]
    fn recognition_uses_best_mask() {
        let mut doc = doc_with_admin();
        let actor = admin();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "a@example.net",
                handle: "auser",
                password_hash: None,
                flags: 0,
                is_bot: false,
                now: 1,
            },
        )
        .unwrap();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "b@example.net",
                handle: "buser",
                password_hash: None,
                flags: 0,
                is_bot: false,
                now: 1,
            },
        )
        .unwrap();
        add_hostmask(&mut doc, &actor, "auser", "*!*@*.example.net", 2).unwrap();
        add_hostmask(&mut doc, &actor, "buser", "*!foo@host.example.net", 3).unwrap();
        // The specific b-mask wins over the generic a-mask.
        assert_eq!(
            recognize(&doc, "nick!foo@host.example.net").as_deref(),
            Some("buser")
        );
        assert_eq!(
            recognize(&doc, "nick!bar@other.example.net").as_deref(),
            Some("auser")
        );
        assert_eq!(recognize(&doc, "nick!x@nowhere.org"), None);
        // CIDR (spec scenario).
        add_hostmask(&mut doc, &actor, "auser", "*!*@192.0.2.0/24", 4).unwrap();
        assert_eq!(recognize(&doc, "n!u@192.0.2.55").as_deref(), Some("auser"));
    }

    // ---- channel flags & privacy ----

    #[test]
    fn channel_flag_grants_and_privacy() {
        let mut doc = doc_with_admin();
        let actor = admin();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "o@example.net",
                handle: "chanop",
                password_hash: None,
                flags: flags("p"),
                is_bot: false,
                now: 1,
            },
        )
        .unwrap();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "m@example.net",
                handle: "member",
                password_hash: None,
                flags: flags("p"),
                is_bot: false,
                now: 1,
            },
        )
        .unwrap();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "s@example.net",
                handle: "stranger",
                password_hash: None,
                flags: 0,
                is_bot: false,
                now: 1,
            },
        )
        .unwrap();
        chchan_flags(&mut doc, &actor, "chanop", "#efnet", flags("omv"), 2).unwrap();
        chchan_flags(&mut doc, &actor, "member", "#efnet", flags("v"), 3).unwrap();

        // Contradictions and global-only bits rejected per-channel.
        assert!(chchan_flags(&mut doc, &actor, "member", "#efnet", flags("od"), 4).is_err());
        assert!(chchan_flags(&mut doc, &actor, "member", "#efnet", flags("p"), 5).is_err());

        // Private channel: only ops/global-masters see it.
        let channel = doc.channels.get_mut("#efnet").unwrap();
        channel
            .settings
            .insert("private".to_string(), "1".to_string());
        let channel = doc.channels.get("#efnet").cloned().unwrap();
        let chanop = doc.user("chanop").cloned().unwrap();
        let member = doc.user("member").cloned().unwrap();
        let stranger = doc.user("stranger").cloned().unwrap();
        assert!(can_view_channel(&doc, &chanop, &channel));
        assert!(!can_view_channel(&doc, &member, &channel));
        assert!(!can_view_channel(&doc, &stranger, &channel));
        assert!(can_view_channel(&doc, &admin(), &channel));

        // Plain channel ops cannot grant bits they lack (auto-op).
        assert!(chchan_flags(&mut doc, &chanop, "member", "#efnet", flags("v"), 6).is_ok());
        assert!(chchan_flags(&mut doc, &chanop, "member", "#efnet", flags("omO"), 7).is_err());
    }

    // ---- bots, links, groups ----

    #[test]
    fn link_peers_need_bot_and_op() {
        let mut bot_ok = UserRecord {
            bot: true,
            flags: flags("oc"),
            ..Default::default()
        };
        bot_ok.handle = "b1".into();
        let mut bot_noop = bot_ok.clone();
        bot_noop.handle = "b2".into();
        bot_noop.flags = flags("c");
        let mut human = UserRecord {
            bot: false,
            flags: flags("o"),
            ..Default::default()
        };
        human.handle = "h1".into();
        assert!(link_peer_allowed(&bot_ok));
        assert!(!link_peer_allowed(&bot_noop));
        assert!(!link_peer_allowed(&human));
    }

    #[test]
    fn groups_default_main_for_bots() {
        let mut doc = doc_with_admin();
        let actor = admin();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "b1@bot.invalid",
                handle: "b1",
                password_hash: None,
                flags: flags("oc"),
                is_bot: true,
                now: 1,
            },
        )
        .unwrap();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "b2@bot.invalid",
                handle: "b2",
                password_hash: None,
                flags: flags("oc"),
                is_bot: true,
                now: 1,
            },
        )
        .unwrap();
        let mut b2 = doc.users.get_mut("b2").cloned().unwrap();
        b2.groups = vec!["edge".to_string()];
        doc.users.insert("b2".to_string(), b2);
        assert!(group_members(&doc, "main").contains(&"b1".to_string()));
        assert!(!group_members(&doc, "main").contains(&"b2".to_string()));
        assert_eq!(group_members(&doc, "edge"), vec!["b2".to_string()]);
        let b1 = doc.user("b1").cloned().unwrap();
        assert!(in_group(&b1, "main"));
        assert!(!in_group(&b1, "edge"));
    }

    // ---- notes ----

    #[test]
    fn notes_caps_routing_and_expiry() {
        let mut doc = doc_with_admin();
        let actor = admin();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "n@example.net",
                handle: "notee",
                password_hash: None,
                flags: 0,
                is_bot: false,
                now: 1,
            },
        )
        .unwrap();
        add_note(&mut doc, "admin", "notee", "hello", None, 100).unwrap();
        add_note(
            &mut doc,
            "admin",
            "notee",
            "via channel",
            Some("#efnet"),
            101,
        )
        .unwrap();
        assert_eq!(list_notes(&doc, "notee").len(), 2);
        assert_eq!(
            list_notes(&doc, "notee")[1].text,
            "[via #efnet] via channel"
        );
        let too_long = "x".repeat(NOTE_MAX + 1);
        assert!(matches!(
            add_note(&mut doc, "admin", "notee", &too_long, None, 102),
            Err(UsersError::NoteTooLong(_))
        ));
        assert!(add_note(&mut doc, "admin", "ghost", "hi", None, 103).is_err());
        assert_eq!(expire_notes(&mut doc, 500, 200), 2, "both expired");
        assert!(list_notes(&doc, "notee").is_empty());
        add_note(&mut doc, "admin", "notee", "fresh", None, 450).unwrap();
        let taken = take_notes(&mut doc, "notee");
        assert_eq!(taken.len(), 1);
        assert!(list_notes(&doc, "notee").is_empty());
    }

    // ---- deflag ----

    #[test]
    fn deflag_table_and_application() {
        // The spec's abuse events.
        let out = deflag_outcome(AbuseEvent::BadCookie, DeflagPolicy::Deop);
        assert_eq!(out.strip_flags, Flags::AUTOOP | Flags::OP);
        assert!(!out.kick);
        let out = deflag_outcome(AbuseEvent::MassDeop, DeflagPolicy::Kick);
        assert!(out.kick);
        let out = deflag_outcome(AbuseEvent::Revenge, DeflagPolicy::Ignore);
        assert_eq!(out.strip_flags, 0);
        let out = deflag_outcome(AbuseEvent::MassOp, DeflagPolicy::Delete);
        assert!(out.remove_access);

        let mut doc = doc_with_admin();
        let actor = admin();
        add_user(
            &mut doc,
            &actor,
            NewUser {
                email: "ab@example.net",
                handle: "abuser",
                password_hash: None,
                flags: flags("p"),
                is_bot: false,
                now: 1,
            },
        )
        .unwrap();
        chchan_flags(&mut doc, &actor, "abuser", "#efnet", flags("Oov"), 2).unwrap();
        let outcome = deflag_outcome(AbuseEvent::BadCookie, DeflagPolicy::Deop);
        let left = apply_deflag(&mut doc, "#efnet", "abuser", &outcome).unwrap();
        assert_eq!(Flags::render(left), "v");
        let outcome = deflag_outcome(AbuseEvent::Revenge, DeflagPolicy::Delete);
        assert_eq!(apply_deflag(&mut doc, "#efnet", "abuser", &outcome), None);
    }

    // ---- su ----

    #[test]
    fn su_rules() {
        let mut admin_rec = admin();
        admin_rec.password_hash =
            Some("$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$dGVzdHRlc3R0ZXN0dGVzdA".to_string());
        let mut plebe = admin_rec.clone();
        plebe.flags = flags("p");
        plebe.handle = "p1".into();
        // Nesting always rejected.
        assert_eq!(su_allowed(&admin_rec, 1), Err(UsersError::SuNested));
        // Admins/owners skip the password.
        assert_eq!(su_allowed(&admin_rec, 0), Ok(true));
        // Others must supply it (and verify against the hash).
        assert_eq!(su_allowed(&plebe, 0), Ok(false));
        // su_password_ok only true for a matching Argon2id hash; a
        // bogus hash simply fails verification.
        assert!(!su_password_ok(&plebe, "anything"));
    }

    // ---- visibility ----

    #[test]
    fn level_visibility() {
        let viewer_master = UserRecord {
            flags: flags("m"),
            handle: "vm".into(),
            ..Default::default()
        };
        let target_admin = admin();
        let target_plebe = UserRecord {
            flags: flags("p"),
            handle: "tp".into(),
            ..Default::default()
        };
        assert!(!can_view_record(&viewer_master, &target_admin));
        assert!(can_view_record(&target_admin, &viewer_master));
        assert!(can_view_record(&viewer_master, &target_plebe));
        assert!(can_view_record(&viewer_master, &viewer_master.clone()));
    }

    // ---- hostmask validation ----

    #[test]
    fn hostmask_validation() {
        assert!(valid_hostmask("*!*@host.example.net"));
        assert!(valid_hostmask("*!*@10.0.0.0/8"));
        assert!(!valid_hostmask("no-at-sign"));
        assert!(!valid_hostmask("has space!*@h"));
        assert!(!valid_hostmask(""));
    }
}
