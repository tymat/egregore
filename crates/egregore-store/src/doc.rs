//! The state document: users, channels, masks, settings, notes,
//! groups, and the audit log (docs/ARCHITECTURE.md §9.1).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Current state schema version. Bump on breaking changes and add a
/// migration step in [`migrate`].
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum audit entries retained in the document (oldest dropped).
pub const AUDIT_CAP: usize = 5_000;

/// Maximum handle length (wraith parity).
pub const MAX_HANDLE: usize = 30;

/// The whole hub-authoritative state. Only the hub persists it;
/// leaves hold an in-memory replica.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDocument {
    pub schema_version: u32,
    /// All accounts and bots, keyed by handle (canonical internal id).
    pub users: BTreeMap<String, UserRecord>,
    /// Channels by display name (lowercased key).
    pub channels: BTreeMap<String, Channel>,
    /// Global `set` surface (key → value).
    pub settings: BTreeMap<String, String>,
    /// Per-bot `botset` overrides (nick → key → value).
    pub botset: BTreeMap<String, BTreeMap<String, String>>,
    /// Global ignores (ban/exempt/invite masks live per channel).
    pub ignores: Vec<Mask>,
    /// Global groups (default `main` always implied).
    pub groups: Vec<String>,
    /// Pending notes.
    pub notes: Vec<Note>,
    /// REST API tokens (hashed; issued/revoked via the web plane).
    #[serde(default)]
    pub api_tokens: Vec<ApiToken>,
    /// Audit trail (capped, newest last).
    pub audit: Vec<AuditEntry>,
}

/// A REST API token record (stored hashed; the raw token is shown
/// exactly once at issue time).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiToken {
    /// SHA-256 of the raw token, base64url.
    pub token_hash: String,
    pub email: String,
    pub created_unix: u64,
    pub label: String,
}

impl StateDocument {
    /// An empty document at the current schema version.
    pub fn empty() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            ..Self::default()
        }
    }

    /// Bootstrap a fresh state with the permanent master admin
    /// (`+an`, the successor of wraith's static permanent owners).
    /// `password_hash` is an Argon2id PHC string.
    pub fn bootstrap(admin_email: &str, password_hash: &str, now: u64) -> Self {
        let mut doc = Self::empty();
        let handle = handle_from_email(admin_email);
        doc.users.insert(
            handle.clone(),
            UserRecord {
                email: admin_email.to_ascii_lowercase(),
                handle,
                nicks: Vec::new(),
                bot: false,
                flags: Flags::OWNER | Flags::MASTER,
                hostmasks: Vec::new(),
                password_hash: Some(password_hash.to_string()),
                ..UserRecord::default()
            },
        );
        doc.audit.push(AuditEntry {
            ts: now,
            actor: "bootstrap".to_string(),
            action: "state-init".to_string(),
            target: admin_email.to_string(),
            source: "-".to_string(),
        });
        doc
    }

    /// Look up a user by handle.
    pub fn user(&self, handle: &str) -> Option<&UserRecord> {
        self.users.get(handle)
    }

    /// Look up a user by login e-mail (case-normalized).
    pub fn user_by_email(&self, email: &str) -> Option<&UserRecord> {
        let email = email.to_ascii_lowercase();
        self.users
            .values()
            .find(|user| user.email.to_ascii_lowercase() == email)
    }

    /// Mutable lookup by login e-mail (case-normalized).
    pub fn user_by_email_mut(&mut self, email: &str) -> Option<&mut UserRecord> {
        let email = email.to_ascii_lowercase();
        self.users
            .values_mut()
            .find(|user| user.email.to_ascii_lowercase() == email)
    }

    /// All users holding a given global flag bit.
    pub fn users_with_flag(&self, flag: u64) -> Vec<&UserRecord> {
        self.users
            .values()
            .filter(|user| user.flags & flag != 0)
            .collect()
    }

    /// Insert or replace a channel under its normalized key.
    pub fn upsert_channel(&mut self, channel: Channel) {
        self.channels.insert(channel.key.clone(), channel);
    }

    /// Record an audit entry, capping the trail.
    pub fn audit(&mut self, entry: AuditEntry) {
        if self.audit.len() >= AUDIT_CAP {
            // Drop the oldest tenth to avoid per-insert shuffling.
            let drop = AUDIT_CAP.div_euclid(10);
            self.audit.drain(..drop);
        }
        self.audit.push(entry);
    }

    /// Normalize a channel name for the map key (`#Foo` → `#foo`).
    pub fn channel_key(name: &str) -> String {
        name.to_ascii_lowercase()
    }
}

/// Derive a valid handle from an e-mail local part (bootstrap only;
/// admins rename freely afterwards).
pub fn handle_from_email(email: &str) -> String {
    let local = email.split('@').next().unwrap_or("admin");
    let cleaned: String = local
        .chars()
        .take(MAX_HANDLE)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "admin".to_string()
    } else {
        trimmed.to_string()
    }
}

/// A valid handle: 1..=MAX_HANDLE chars, no whitespace, no '@'.
pub fn valid_handle(handle: &str) -> bool {
    !handle.is_empty()
        && handle.chars().count() <= MAX_HANDLE
        && !handle
            .chars()
            .any(|c| c.is_whitespace() || c == '@' || c == ':')
}

/// Global flag letters (wraith `src/flags.h` parity, FEATURES §10).
/// Case matters: `O` is auto-op, `o` is op. `PERMANENT` has no letter
/// — it marks the bootstrapped master admin and never crosses the
/// wire.
pub struct Flags;

impl Flags {
    pub const ADMIN: u64 = 1 << 0; // a — top level, implies n i j p
    pub const OWNER: u64 = 1 << 1; // n — implies m
    pub const MASTER: u64 = 1 << 2; // m — botmaster, implies o
    pub const OP: u64 = 1 << 3; // o — channel op
    pub const PARTY: u64 = 1 << 4; // p — partyline/botnet access
    pub const HUBA: u64 = 1 << 5; // i — hub access, implies j
    pub const CHUBA: u64 = 1 << 6; // j — chanhub access
    pub const AUTOOP: u64 = 1 << 7; // O — auto-op, implies o
    pub const DEOP: u64 = 1 << 8; // d — never-op
    pub const KICK: u64 = 1 << 9; // k — kick access
    pub const QUIET: u64 = 1 << 10; // q — never voiced
    pub const VOICE: u64 = 1 << 11; // v — auto-voice
    pub const NOFLOOD: u64 = 1 << 12; // x — exempt from flood checks
    pub const WASOPTEST: u64 = 1 << 13; // w — wasop test flag
                                        // Bot-only flags (wraith BOT_*).
    pub const BACKUP: u64 = 1 << 14; // B — userfile backup peer
    pub const CHANHUB: u64 = 1 << 15; // c — channel hub bot
    pub const FLOODBOT: u64 = 1 << 16; // f — flood lane
    pub const UPDATEHUB: u64 = 1 << 17; // u — update distribution
    pub const DORESOLV: u64 = 1 << 18; // r — reverse DNS role
    pub const DOLIMIT: u64 = 1 << 19; // l — dynamic limit
    pub const DOVOICE: u64 = 1 << 20; // y — voice management
    /// Marker for the permanent master admin; not a letter, not
    /// shared, not grantable.
    pub const PERMANENT: u64 = 1 << 31;

    /// Every letter → bit pair, canonical render order.
    const LETTERS: [(char, u64); 21] = [
        ('a', Self::ADMIN),
        ('n', Self::OWNER),
        ('m', Self::MASTER),
        ('o', Self::OP),
        ('p', Self::PARTY),
        ('i', Self::HUBA),
        ('j', Self::CHUBA),
        ('O', Self::AUTOOP),
        ('d', Self::DEOP),
        ('k', Self::KICK),
        ('q', Self::QUIET),
        ('v', Self::VOICE),
        ('x', Self::NOFLOOD),
        ('w', Self::WASOPTEST),
        ('B', Self::BACKUP),
        ('c', Self::CHANHUB),
        ('f', Self::FLOODBOT),
        ('u', Self::UPDATEHUB),
        ('r', Self::DORESOLV),
        ('l', Self::DOLIMIT),
        ('y', Self::DOVOICE),
    ];

    /// Letter → bit (case-sensitive).
    pub fn bit(letter: char) -> Option<u64> {
        Self::LETTERS
            .iter()
            .find(|(l, _)| *l == letter)
            .map(|(_, bit)| *bit)
    }

    /// Parse a flag string like "anm" or "n-m+O" (`-` switches to
    /// subtraction until the next `+`; unknown letters are collected,
    /// never fatal — parity with wraith's tolerant readers).
    pub fn parse(letters: &str) -> (u64, Vec<char>) {
        let mut bits = 0u64;
        let mut unknown = Vec::new();
        let mut subtract = false;
        for letter in letters.chars() {
            match letter {
                '-' => subtract = true,
                '+' => subtract = false,
                _ => match Self::bit(letter) {
                    Some(bit) => {
                        if subtract {
                            bits &= !bit;
                        } else {
                            bits |= bit;
                        }
                    }
                    None => unknown.push(letter),
                },
            }
        }
        (bits, unknown)
    }

    /// Render a bitmask back to wraith letters (canonical order).
    pub fn render(bits: u64) -> String {
        let mut out = String::new();
        for (letter, bit) in Self::LETTERS {
            if bits & bit != 0 {
                out.push(letter);
            }
        }
        out
    }
}

/// An account (or bot: `bot = true`) — ARCHITECTURE §9.1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    /// Unique, case-normalized login identity (nickname-agnostic).
    pub email: String,
    /// Canonical internal id (≤30 chars, admin-renameable).
    pub handle: String,
    /// Registered nicks owned by the account.
    pub nicks: Vec<String>,
    /// Bot marker (= `UserRecord` with bot semantics).
    pub bot: bool,
    /// Global flags (letter bitmask, `Flags`).
    pub flags: u64,
    /// Hostmasks (wildmatch patterns).
    pub hostmasks: Vec<String>,
    /// Argon2id PHC string (never plaintext).
    pub password_hash: Option<String>,
    /// Per-command password hashes (write-only surface).
    pub cmdpass: BTreeMap<String, String>,
    /// Free-form admin comment.
    pub comment: Option<String>,
    /// Info lines (shown by `.whois`).
    pub info_lines: Vec<String>,
    /// Last seen: (unix ts, where).
    pub laston: Option<(u64, String)>,
    /// (unix ts, by-handle).
    pub added: (u64, String),
    /// (unix ts, by-handle), if ever modified.
    pub modified: Option<(u64, String)>,
    /// SET key-value entries on the record.
    pub set: BTreeMap<String, String>,
    /// Feature-flags number (bots, buildts-family).
    pub fflags: Option<u64>,
    /// OS/shell info (bots, from `si`).
    pub os_info: Option<String>,
    /// Bot address (`host:port` family, informational).
    pub address: Option<String>,
    /// Hub level (999 = leaf; hubs may link to hubs).
    pub hub_level: u16,
    /// Uplink bot handle, if any.
    pub uplink: Option<String>,
    /// Group memberships.
    pub groups: Vec<String>,
}

impl UserRecord {
    /// Whether the user holds every bit in `wanted`.
    pub fn has_flags(&self, wanted: u64) -> bool {
        self.flags & wanted == wanted
    }

    /// Add a nick if not present (case-insensitive).
    pub fn add_nick(&mut self, nick: &str) -> bool {
        let taken = self
            .nicks
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(nick));
        if taken {
            false
        } else {
            self.nicks.push(nick.to_string());
            true
        }
    }
}

/// Per-(user, channel) record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChanUserRec {
    pub handle: String,
    /// Channel flag bits (`Flags`, scoped to the channel).
    pub flags: u64,
    /// (unix ts, where).
    pub laston: Option<(u64, String)>,
    /// Per-channel info line.
    pub info: Option<String>,
}

/// A channel and everything on it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channel {
    /// Map key (lowercased).
    pub key: String,
    /// Display name as configured.
    pub dname: String,
    /// Channel flag bitmask (FEATURES §7.1 letters).
    pub chanflags: u64,
    /// Channel settings (key → value, wraith's `cset` surface).
    pub settings: BTreeMap<String, String>,
    /// Protected modes to enforce (e.g. "nt").
    pub need_modes: Option<String>,
    /// Protected channel key.
    pub need_key: Option<String>,
    /// Protected limit.
    pub need_limit: Option<u32>,
    /// Enforced topic.
    pub topic: Option<String>,
    /// Ban/exempt/invite masks.
    pub masks: Vec<Mask>,
    /// Groups whose bots join this channel.
    pub groups: Vec<String>,
    /// FiSH key (optional module).
    pub fish_key: Option<String>,
    /// (handle, unix ts).
    pub added_by: (String, u64),
    /// Per-user records keyed by handle.
    pub chan_users: BTreeMap<String, ChanUserRec>,
}

/// Mask kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MaskKind {
    Ban,
    Exempt,
    Invite,
    Ignore,
}

impl MaskKind {
    /// The wraith share type char.
    pub fn as_char(self) -> char {
        match self {
            MaskKind::Ban => 'b',
            MaskKind::Exempt => 'e',
            MaskKind::Invite => 'I',
            MaskKind::Ignore => 'i',
        }
    }

    pub fn from_char(letter: char) -> Option<Self> {
        Some(match letter {
            'b' => MaskKind::Ban,
            'e' => MaskKind::Exempt,
            'I' => MaskKind::Invite,
            'i' => MaskKind::Ignore,
            _ => return None,
        })
    }
}

/// A ban/exempt/invite/ignore mask.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mask {
    pub kind: MaskKind,
    /// Wildmatch pattern (may be CIDR).
    pub pattern: String,
    /// Absolute unix expiry, if not permanent.
    pub expires: Option<u64>,
    pub sticky: bool,
    /// Percent-encoded on the wire (may contain spaces).
    pub reason: String,
    pub creator: String,
}

/// A pending note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    pub from: String,
    pub to: String,
    pub ts: u64,
    pub text: String,
}

/// Audit entry: who did what to whom, when, from where.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: u64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub source: String,
}

/// Schema-version check + migration hook, run hub-side on load and
/// before every sync send.
pub fn migrate(doc: &mut StateDocument) -> Result<(), String> {
    if doc.schema_version > SCHEMA_VERSION {
        return Err(format!(
            "state schema v{} is newer than this build (v{}) — upgrade \
             the hub binary first",
            doc.schema_version, SCHEMA_VERSION
        ));
    }
    // v1 is the first schema; no older generations to migrate yet.
    doc.schema_version = SCHEMA_VERSION;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_creates_permanent_owner() {
        let doc = StateDocument::bootstrap("Admin@Example.NET", "$argon2id$phc", 100);
        let user = doc
            .user_by_email("admin@example.net")
            .expect("owner exists");
        assert!(user.has_flags(Flags::OWNER | Flags::MASTER));
        assert_eq!(user.handle, "Admin");
        assert_eq!(doc.audit.len(), 1);
        assert_eq!(doc.schema_version, SCHEMA_VERSION);
    }

    #[test]
    fn handle_derivation_and_validation() {
        assert_eq!(handle_from_email("owner+x@example.net"), "owner-x");
        assert_eq!(handle_from_email("!!!@example.net"), "admin");
        assert!(valid_handle("rewound"));
        assert!(!valid_handle(""));
        assert!(!valid_handle("a".repeat(31).as_str()));
        assert!(!valid_handle("has space"));
        assert!(!valid_handle("user@host"));
    }

    #[test]
    fn flags_roundtrip_and_parse() {
        let (bits, unknown) = Flags::parse("anm");
        assert!(unknown.is_empty());
        assert_eq!(Flags::render(bits), "anm");
        let (bits, unknown) = Flags::parse("z-a+o");
        assert_eq!(unknown, vec!['z']);
        assert_eq!(Flags::render(bits), "o");
    }

    #[test]
    fn nick_addition_is_case_insensitive() {
        let mut user = UserRecord::default();
        assert!(user.add_nick("Rewound"));
        assert!(!user.add_nick("rewound"));
        assert_eq!(user.nicks, vec!["Rewound".to_string()]);
    }

    #[test]
    fn audit_capping_keeps_newest() {
        let mut doc = StateDocument::empty();
        for i in 0..(AUDIT_CAP + 100) {
            doc.audit(AuditEntry {
                ts: i as u64,
                actor: "x".to_string(),
                action: "y".to_string(),
                target: "z".to_string(),
                source: "-".to_string(),
            });
        }
        assert!(doc.audit.len() <= AUDIT_CAP);
        let newest = doc.audit.last().map(|entry| entry.ts).unwrap_or_default();
        assert_eq!(newest, (AUDIT_CAP + 100) as u64 - 1, "newest kept");
    }

    #[test]
    fn migrate_rejects_future_versions() {
        let mut doc = StateDocument::empty();
        doc.schema_version = SCHEMA_VERSION + 1;
        assert!(migrate(&mut doc).is_err());
    }
}
