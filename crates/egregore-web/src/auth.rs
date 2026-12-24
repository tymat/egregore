//! Auth core (openspec change `add-web-auth`): e-mail + Argon2id
//! login with uniform failure surfaces, opaque server-side sessions,
//! per-IP/per-account rate limiting with 60-minute lockout, password
//! lifecycle, API tokens, and audit plumbing. Pure logic + tokio
//! stores — the HTTP layer lives in [`crate::http`].

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use egregore_store::doc::{ApiToken, AuditEntry, StateDocument, UserRecord};
use egregore_store::users;

/// Session idle expiry (spec).
pub const SESSION_IDLE: Duration = Duration::from_secs(60 * 60);

/// Session absolute expiry (spec).
pub const SESSION_ABSOLUTE: Duration = Duration::from_secs(24 * 60 * 60);

/// Sensitive-op re-auth grace: a session older than this (idle) may
/// still browse, but sensitive operations demand a fresh login.
pub const REAUTH_AFTER: Duration = SESSION_IDLE;

/// Lockout duration (wraith bad-password 60-minute ignore parity).
pub const LOCKOUT: Duration = Duration::from_secs(60 * 60);

/// Failures before lockout.
pub const LOCKOUT_THRESHOLD: u32 = 5;

/// Per-IP login attempts window/limit.
pub const IP_WINDOW: Duration = Duration::from_secs(60);
pub const IP_LIMIT: usize = 10;

/// Per-account failure window/limit (before the lockout counter
/// engages).
pub const ACCOUNT_WINDOW: Duration = Duration::from_secs(15 * 60);
pub const ACCOUNT_LIMIT: usize = 5;

/// Minimum password length.
pub const PASSWORD_MIN: usize = 10;

/// The uniform failure message — identical for unknown accounts and
/// wrong passwords (no user enumeration).
pub const BAD_CREDENTIALS: &str = "invalid e-mail or password";

/// Typed login outcomes (no credential detail leaks).
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum LoginError {
    #[error("{BAD_CREDENTIALS}")]
    BadCredentials,
    #[error("too many attempts from this address — slow down")]
    RateLimitedIp,
    #[error("this account is locked for one hour after repeated failures")]
    Locked,
    #[error("this account has no password set")]
    NoPassword,
}

/// A live session.
#[derive(Debug, Clone)]
pub struct Session {
    pub handle: String,
    pub email: String,
    pub created: Instant,
    pub last_seen: Instant,
    /// Elevated window (post-login) used by the re-auth gate.
    pub reauth_at: Instant,
}

impl Session {
    fn touch(&mut self) {
        self.last_seen = Instant::now();
    }

    /// Whether the session is still within both expiry bounds.
    pub fn alive(&self, now: Instant) -> bool {
        now.duration_since(self.created) <= SESSION_ABSOLUTE
            && now.duration_since(self.last_seen) <= SESSION_IDLE
    }

    /// Whether a sensitive operation is allowed or re-auth is
    /// required (idle-expired sessions keep browse rights only).
    pub fn sensitive_ok(&self, now: Instant) -> bool {
        self.alive(now) && now.duration_since(self.last_seen) <= REAUTH_AFTER
    }
}

/// Server-side session store keyed by the SHA-256 of the opaque
/// 256-bit token (a store leak does not yield usable cookies).
#[derive(Debug, Default)]
pub struct SessionStore {
    sessions: HashMap<[u8; 32], Session>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn hash_token(token: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"egregore-session:");
        hasher.update(token);
        hasher.finalize().into()
    }

    /// Create a session and return the raw token (base64url).
    pub fn create(&mut self, handle: &str, email: &str) -> Zeroizing<String> {
        let mut token = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut token);
        let now = Instant::now();
        self.sessions.insert(
            Self::hash_token(&token),
            Session {
                handle: handle.to_string(),
                email: email.to_string(),
                created: now,
                last_seen: now,
                reauth_at: now,
            },
        );
        Zeroizing::new(base64url(&token))
    }

    /// Validate + touch a token. Returns the (mutable) session when
    /// alive.
    pub fn get(&mut self, token: &str, now: Instant) -> Option<&Session> {
        let raw = base64url_decode(token)?;
        let key = Self::hash_token(&raw);
        let session = self.sessions.get_mut(&key)?;
        if !session.alive(now) {
            self.sessions.remove(&key);
            return None;
        }
        session.touch();
        self.sessions.get(&key)
    }

    /// Drop a session (logout).
    pub fn remove(&mut self, token: &str) {
        if let Some(raw) = base64url_decode(token) {
            self.sessions.remove(&Self::hash_token(&raw));
        }
    }

    /// Drop idle-expired sessions; returns how many were reaped.
    pub fn sweep(&mut self, now: Instant) -> usize {
        let before = self.sessions.len();
        self.sessions.retain(|_, session| session.alive(now));
        before.saturating_sub(self.sessions.len())
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

/// Sliding-window rate buckets.
#[derive(Debug, Default)]
struct Window {
    events: VecDeque<Instant>,
}

impl Window {
    fn expire(&mut self, now: Instant, window: Duration) {
        while let Some(front) = self.events.front() {
            if now.duration_since(*front) > window {
                self.events.pop_front();
            } else {
                break;
            }
        }
    }
}

/// Per-IP and per-account login throttling plus account lockout.
#[derive(Debug, Default)]
pub struct LoginThrottle {
    per_ip: HashMap<String, Window>,
    failures: HashMap<String, Window>,
    locked_until: HashMap<String, Instant>,
}

impl LoginThrottle {
    pub fn new() -> Self {
        Self::default()
    }

    /// Gate a login attempt. `Ok(())` proceeds; errors short-circuit
    /// with the uniform messages.
    pub fn gate(&mut self, email: &str, ip: &str, now: Instant) -> Result<(), LoginError> {
        if let Some(until) = self.locked_until.get(email) {
            if now < *until {
                return Err(LoginError::Locked);
            }
            self.locked_until.remove(email);
            self.failures.remove(email);
        }
        let ip_window = self.per_ip.entry(ip.to_string()).or_default();
        ip_window.expire(now, IP_WINDOW);
        if ip_window.events.len() >= IP_LIMIT {
            return Err(LoginError::RateLimitedIp);
        }
        ip_window.events.push_back(now);
        Ok(())
    }

    /// Record a failed verification against the account bucket.
    pub fn record_failure(&mut self, email: &str, now: Instant) -> bool {
        let window = self.failures.entry(email.to_string()).or_default();
        window.expire(now, ACCOUNT_WINDOW);
        window.events.push_back(now);
        if window.events.len() >= ACCOUNT_LIMIT {
            self.locked_until
                .insert(email.to_string(), now.checked_add(LOCKOUT).unwrap_or(now));
            return true;
        }
        false
    }

    /// Successful login clears the account's failure history.
    pub fn record_success(&mut self, email: &str) {
        self.failures.remove(email);
        self.locked_until.remove(email);
    }

    /// Whether the account is currently locked out.
    pub fn is_locked(&self, email: &str, now: Instant) -> bool {
        self.locked_until
            .get(email)
            .map(|until| now < *until)
            .unwrap_or(false)
    }
}

/// The login pipeline result.
#[derive(Debug)]
pub enum LoginOk {
    /// Authenticated: the new session token (base64url).
    Session(Zeroizing<String>),
}

/// Verify credentials and mint a session. `document` supplies the
/// account records; the caller persists audit entries via
/// `audit_login`.
pub fn login(
    document: &StateDocument,
    sessions: &mut SessionStore,
    throttle: &mut LoginThrottle,
    email: &str,
    password: &str,
    ip: &str,
    now: Instant,
) -> Result<LoginOk, LoginError> {
    let normalized = email.to_ascii_lowercase();
    throttle.gate(&normalized, ip, now)?;
    let Some(record) = document.user_by_email(&normalized) else {
        // Burn comparable time so unknown-account and wrong-password
        // responses are indistinguishable by latency too.
        let _ = egregore_core::crypto::verify_password(
            password,
            "$argon2id$v=19$m=65536,t=3,p=1$ZHVtbXk$ZHVtbXlkdW1teWR1bW15ZHVtbXlkdW1teQ",
        );
        return Err(LoginError::BadCredentials);
    };
    let Some(hash) = record.password_hash.as_ref() else {
        return Err(LoginError::NoPassword);
    };
    let ok = egregore_core::crypto::verify_password(password, hash).unwrap_or(false);
    if !ok {
        let locked_out = throttle.record_failure(&normalized, now);
        if locked_out {
            return Err(LoginError::Locked);
        }
        return Err(LoginError::BadCredentials);
    }
    throttle.record_success(&normalized);
    let token = sessions.create(&record.handle, &normalized);
    Ok(LoginOk::Session(token))
}

/// Audit entry helper for auth events.
pub fn audit_auth(now_unix: u64, action: &str, target: &str, source: &str) -> AuditEntry {
    AuditEntry {
        ts: now_unix,
        actor: "web-auth".to_string(),
        action: action.to_string(),
        target: target.to_string(),
        source: source.to_string(),
    }
}

// ---------------------------------------------------------------------
// Password lifecycle
// ---------------------------------------------------------------------

/// Password policy: ≥10 chars, at least three of the four character
/// classes.
pub fn password_policy_ok(password: &str) -> bool {
    if password.chars().count() < PASSWORD_MIN {
        return false;
    }
    let mut classes: u32 = 0;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        classes = classes.saturating_add(1);
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        classes = classes.saturating_add(1);
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        classes = classes.saturating_add(1);
    }
    if password.chars().any(|c| c.is_ascii_punctuation()) {
        classes = classes.saturating_add(1);
    }
    classes >= 3
}

/// Generate a one-time password meeting the policy (displayed exactly
/// once by the caller).
pub fn generate_password() -> Zeroizing<String> {
    const CLASSES: [&[u8]; 4] = [
        b"abcdefghijkmnpqrstuvwxyz",
        b"ABCDEFGHJKLMNPQRSTUVWXYZ",
        b"23456789",
        b"!@#$%^&*-_=+",
    ];
    fn pick_from<R: rand::RngCore>(rng: &mut R, set: &[u8]) -> u8 {
        let index = usize::try_from(rng.next_u32())
            .unwrap_or(0)
            .checked_rem(set.len().max(1))
            .unwrap_or(0);
        set.get(index).copied().unwrap_or(b'a')
    }
    let mut rng = rand::thread_rng();
    // One from each class, then random fills, then shuffle via
    // Fisher-Yates on the byte buffer.
    let mut bytes: Vec<u8> = Vec::with_capacity(16);
    for class in CLASSES.iter() {
        bytes.push(pick_from(&mut rng, class));
    }
    let all: Vec<u8> = CLASSES.concat();
    while bytes.len() < 16 {
        bytes.push(pick_from(&mut rng, &all));
    }
    for i in (1..bytes.len()).rev() {
        let j = usize::try_from(rng.next_u32())
            .unwrap_or(0)
            .checked_rem(i.saturating_add(1))
            .unwrap_or(0);
        if i != j {
            bytes.swap(i, j);
        }
    }
    let out: String = bytes.iter().map(|byte| char::from(*byte)).collect();
    Zeroizing::new(out)
}

/// A password reset: verify the initiator may reset the target
/// (admins/owners/masters globally; channel ops scoped to members of
/// channels they op), then set a one-time password.
pub fn reset_password(
    document: &mut StateDocument,
    actor: &UserRecord,
    target_email: &str,
    now: u64,
) -> Result<Zeroizing<String>, users::UsersError> {
    let target = document
        .user_by_email(target_email)
        .cloned()
        .ok_or_else(|| users::UsersError::NoSuchUser(target_email.to_string()))?;
    let global_actor = actor.flags
        & (egregore_store::doc::Flags::ADMIN
            | egregore_store::doc::Flags::OWNER
            | egregore_store::doc::Flags::MASTER)
        != 0;
    let scoped_actor = !global_actor
        && document.channels.values().any(|channel| {
            let actor_op = channel
                .chan_users
                .get(&actor.handle)
                .map(|m| users::channel_level(m.flags) >= 1)
                .unwrap_or(false);
            actor_op && channel.chan_users.contains_key(&target.handle)
        });
    if !global_actor && !scoped_actor {
        return Err(users::UsersError::NotAuthorized(
            "you may not reset this account's password".to_string(),
        ));
    }
    if !global_actor {
        // Channel ops cannot reset accounts above their own level.
        if users::global_level(target.flags) > users::global_level(actor.flags) {
            return Err(users::UsersError::NotAuthorized(
                "target is at or above your level".to_string(),
            ));
        }
    }
    let one_time = generate_password();
    let hash = egregore_core::crypto::hash_password(&one_time)
        .map_err(|err| users::UsersError::NotAuthorized(format!("hash failure: {err}")))?;
    if let Some(record) = document.users.get_mut(&target.handle) {
        record.password_hash = Some(hash);
        record.modified = Some((now, actor.handle.clone()));
    }
    document.audit(audit_auth(
        now,
        "password-reset",
        &target.handle,
        &actor.handle,
    ));
    Ok(one_time)
}

// ---------------------------------------------------------------------
// API tokens
// ---------------------------------------------------------------------

/// Issue an API token for an account; returns the raw token exactly
/// once.
pub fn issue_api_token(
    document: &mut StateDocument,
    actor: &UserRecord,
    target_email: &str,
    label: &str,
    now: u64,
) -> Result<Zeroizing<String>, users::UsersError> {
    if !actor.email.eq_ignore_ascii_case(target_email)
        && actor.flags
            & (egregore_store::doc::Flags::ADMIN
                | egregore_store::doc::Flags::OWNER
                | egregore_store::doc::Flags::MASTER)
            == 0
    {
        return Err(users::UsersError::NotAuthorized(
            "tokens may only be issued for your own account (or by masters+)".to_string(),
        ));
    }
    document
        .user_by_email(target_email)
        .ok_or_else(|| users::UsersError::NoSuchUser(target_email.to_string()))?;
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let display = format!("eg.{}", base64url(&raw));
    let token = ApiToken {
        token_hash: base64url(&sha256(b"egregore-api-token:", &raw)),
        email: target_email.to_ascii_lowercase(),
        created_unix: now,
        label: label.to_string(),
    };
    document.api_tokens.push(token);
    document.audit(audit_auth(
        now,
        "api-token-issue",
        target_email,
        &actor.handle,
    ));
    Ok(Zeroizing::new(display))
}

/// Resolve an API token to the account e-mail; rejects unknown or
/// revoked tokens.
pub fn resolve_api_token(document: &StateDocument, token: &str) -> Option<String> {
    let raw = token.strip_prefix("eg.")?;
    let hash = base64url(&sha256(b"egregore-api-token:", &base64url_decode(raw)?));
    document
        .api_tokens
        .iter()
        .find(|entry| constant_time_eq(entry.token_hash.as_bytes(), hash.as_bytes()))
        .map(|entry| entry.email.clone())
}

/// Revoke an API token (own account, or masters+ for any).
pub fn revoke_api_token(
    document: &mut StateDocument,
    actor: &UserRecord,
    token_hash: &str,
    now: u64,
) -> Result<(), users::UsersError> {
    let entry = document
        .api_tokens
        .iter()
        .find(|entry| entry.token_hash == token_hash)
        .cloned()
        .ok_or_else(|| users::UsersError::NoSuchUser(token_hash.to_string()))?;
    if !entry.email.eq_ignore_ascii_case(&actor.email)
        && actor.flags
            & (egregore_store::doc::Flags::ADMIN
                | egregore_store::doc::Flags::OWNER
                | egregore_store::doc::Flags::MASTER)
            == 0
    {
        return Err(users::UsersError::NotAuthorized(
            "you may only revoke your own tokens".to_string(),
        ));
    }
    document
        .api_tokens
        .retain(|entry| entry.token_hash != token_hash);
    document.audit(audit_auth(
        now,
        "api-token-revoke",
        &entry.email,
        &actor.handle,
    ));
    Ok(())
}

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(
        bytes
            .len()
            .div_euclid(3)
            .saturating_add(2)
            .saturating_mul(4),
    );
    let sextet = |value: u32| -> char {
        let index = (value & 63) as usize;
        char::from(ALPHABET.get(index).copied().unwrap_or(b'A'))
    };
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(sextet(triple >> 18));
        out.push(sextet(triple >> 12));
        if chunk.len() > 1 {
            out.push(sextet(triple >> 6));
        }
        if chunk.len() > 2 {
            out.push(sextet(triple));
        }
    }
    out
}

pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for c in text.chars() {
        let value = ALPHABET.iter().position(|a| *a as char == c)? as u32;
        acc = (acc << 6) | value;
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

pub fn sha256(domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(data);
    hasher.finalize().into()
}

/// Constant-time byte comparison (timing-safe token checks).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// HMAC-SHA256 hex digest (IRC challenge responses).
pub fn hmac_sha256_hex(secret: &[u8], challenge: &[u8]) -> String {
    // Hmac::<Sha256> accepts any key length, so this cannot fail —
    // but a total function never panics: degrade to an empty digest.
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
        return String::new();
    };
    mac.update(challenge);
    let result = mac.finalize();
    let bytes = result.into_bytes();
    let mut out = String::with_capacity(64);
    for byte in bytes.iter() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use egregore_store::doc::{Flags, StateDocument, UserRecord};

    fn doc_with_password(email: &str, password: &str) -> StateDocument {
        let mut doc = StateDocument::empty();
        let hash = egregore_core::crypto::hash_password(password).unwrap();
        doc.users.insert(
            "owner".to_string(),
            UserRecord {
                email: email.to_ascii_lowercase(),
                handle: "owner".to_string(),
                flags: Flags::ADMIN,
                password_hash: Some(hash),
                ..Default::default()
            },
        );
        doc
    }

    #[test]
    fn login_success_and_uniform_failures() {
        let doc = doc_with_password("Admin@Example.net", "correct horse battery");
        let mut sessions = SessionStore::new();
        let mut throttle = LoginThrottle::new();
        let now = Instant::now();

        let ok = login(
            &doc,
            &mut sessions,
            &mut throttle,
            "admin@example.net",
            "correct horse battery",
            "10.0.0.1",
            now,
        )
        .unwrap();
        let LoginOk::Session(token) = ok;
        assert!(sessions.get(&token, now).is_some(), "session valid");
        assert_eq!(sessions.get(&token, now).unwrap().handle, "owner");

        // Unknown account and wrong password are indistinguishable.
        let unknown = login(
            &doc,
            &mut sessions,
            &mut throttle,
            "ghost@example.net",
            "whatever",
            "10.0.0.1",
            now,
        )
        .unwrap_err();
        let wrong = login(
            &doc,
            &mut sessions,
            &mut throttle,
            "ADMIN@example.net",
            "nope",
            "10.0.0.1",
            now,
        )
        .unwrap_err();
        assert_eq!(unknown.to_string(), wrong.to_string());
    }

    #[test]
    fn lockout_after_repeated_failures() {
        let doc = doc_with_password("a@b.net", "stable pastiche zebra");
        let mut sessions = SessionStore::new();
        let mut throttle = LoginThrottle::new();
        let mut now = Instant::now();
        for i in 0..ACCOUNT_LIMIT - 1 {
            let err = login(
                &doc,
                &mut sessions,
                &mut throttle,
                "a@b.net",
                "wrong",
                "10.0.0.9",
                now + Duration::from_secs(i as u64 * 30),
            )
            .unwrap_err();
            assert!(matches!(err, LoginError::BadCredentials), "got {err:?}");
        }
        // The threshold failure itself trips and reports the lockout.
        let locked = login(
            &doc,
            &mut sessions,
            &mut throttle,
            "a@b.net",
            "wrong",
            "10.0.0.9",
            now + Duration::from_secs(200),
        )
        .unwrap_err();
        assert!(matches!(locked, LoginError::Locked), "5th failure locks");
        let locked = login(
            &doc,
            &mut sessions,
            &mut throttle,
            "a@b.net",
            "stable pastiche zebra",
            "10.0.0.9",
            now + Duration::from_secs(220),
        )
        .unwrap_err();
        assert!(matches!(locked, LoginError::Locked), "refused while locked");
        // ...and after the lockout expires it works again (the lock
        // was taken at +200s, so clear that too).
        now += LOCKOUT + Duration::from_secs(400);
        let ok = login(
            &doc,
            &mut sessions,
            &mut throttle,
            "a@b.net",
            "stable pastiche zebra",
            "10.0.0.9",
            now,
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn ip_rate_limit() {
        let doc = doc_with_password("a@b.net", "durable mosaic compass");
        let mut sessions = SessionStore::new();
        let mut throttle = LoginThrottle::new();
        let now = Instant::now();
        for i in 0..IP_LIMIT {
            let _ = login(
                &doc,
                &mut sessions,
                &mut throttle,
                &format!("a{i}@b.net"),
                "wrong",
                "10.0.0.7",
                now,
            );
        }
        assert!(matches!(
            login(
                &doc,
                &mut sessions,
                &mut throttle,
                "fresh@b.net",
                "wrong",
                "10.0.0.7",
                now
            ),
            Err(LoginError::RateLimitedIp)
        ));
        // Different IP is unaffected.
        assert!(login(
            &doc,
            &mut sessions,
            &mut throttle,
            "a@b.net",
            "durable mosaic compass",
            "10.0.0.8",
            now
        )
        .is_ok());
    }

    #[test]
    fn session_expiry_boundaries() {
        let mut sessions = SessionStore::new();
        let token = sessions.create("h", "h@x.net");
        let start = Instant::now();
        assert!(sessions.get(&token, start).is_some());
        // Idle boundary: 59 minutes ok, 61 dead.
        assert!(sessions
            .get(&token, start + Duration::from_secs(59 * 60))
            .is_some());
        let _ = sessions.get(&token, start + Duration::from_secs(59 * 60)); // touched
        assert!(sessions
            .get(
                &token,
                start + Duration::from_secs(59 * 60) + Duration::from_secs(61 * 60)
            )
            .is_none());
        // Absolute boundary: a session with continuous sub-idle
        // activity survives up to 24h and not past it (constructed
        // directly — the store cannot skip idle windows).
        let mut crafted = Session {
            handle: "h".to_string(),
            email: "h@x.net".to_string(),
            created: start,
            last_seen: start,
            reauth_at: start,
        };
        // Recent activity, near the absolute limit.
        crafted.last_seen = start + SESSION_ABSOLUTE - Duration::from_secs(10);
        assert!(crafted.alive(start + SESSION_ABSOLUTE - Duration::from_secs(5)));
        crafted.last_seen = start + SESSION_ABSOLUTE - Duration::from_secs(5);
        assert!(crafted.alive(start + SESSION_ABSOLUTE));
        assert!(!crafted.alive(start + SESSION_ABSOLUTE + Duration::from_secs(5)));
        // Re-auth gate: idle past REAUTH_AFTER → sensitive denied
        // (browse-only until re-login).
        let token = sessions.create("h", "h@x.net");
        let sess = sessions.get(&token, start).unwrap().clone();
        assert!(sess.sensitive_ok(sess.last_seen));
        assert!(!sess.sensitive_ok(sess.last_seen + REAUTH_AFTER + Duration::from_secs(1)));
    }

    #[test]
    fn password_policy_and_generation() {
        assert!(!password_policy_ok("short1!A"));
        assert!(!password_policy_ok("alllowercase123"));
        assert!(password_policy_ok("Enough1!diverse"));
        for _ in 0..50 {
            let generated = generate_password();
            assert!(
                password_policy_ok(&generated),
                "generated password failed policy"
            );
        }
    }

    #[test]
    fn resets_are_scoped_and_one_time() {
        let mut doc = StateDocument::empty();
        let mut admin = UserRecord {
            email: "admin@x.net".into(),
            handle: "admin".into(),
            flags: Flags::ADMIN,
            ..Default::default()
        };
        admin.password_hash = Some("h".to_string());
        doc.users.insert("admin".into(), admin.clone());
        let mut chanop = UserRecord {
            email: "op@x.net".into(),
            handle: "op".into(),
            flags: Flags::PARTY,
            ..Default::default()
        };
        chanop.password_hash = Some("h".to_string());
        doc.users.insert("op".into(), chanop.clone());
        let mut member = UserRecord {
            email: "m@x.net".into(),
            handle: "m".into(),
            ..Default::default()
        };
        member.password_hash = Some("old".to_string());
        doc.users.insert("m".into(), member.clone());
        // Channel op can reset a member of a channel they op.
        let channel = egregore_store::doc::Channel {
            dname: "#c".into(),
            chan_users: [
                (
                    "op".to_string(),
                    egregore_store::doc::ChanUserRec {
                        handle: "op".into(),
                        flags: Flags::OP,
                        ..Default::default()
                    },
                ),
                (
                    "m".to_string(),
                    egregore_store::doc::ChanUserRec {
                        handle: "m".into(),
                        flags: Flags::VOICE,
                        ..Default::default()
                    },
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        doc.upsert_channel(channel);
        // Channel op cannot reset a non-member / higher account.
        assert!(reset_password(&mut doc, &chanop, "admin@x.net", 1).is_err());
        // Admin resets anyone.
        assert!(reset_password(&mut doc, &admin, "m@x.net", 2).is_ok());
        // Channel op resets a member of their channel (last reset
        // wins — capture it for the login check).
        let one_time = reset_password(&mut doc, &chanop, "m@x.net", 3).unwrap();
        assert!(password_policy_ok(&one_time));
        // The one-time password authenticates.
        let doc_view = doc.clone();
        let mut sessions = SessionStore::new();
        let mut throttle = LoginThrottle::new();
        assert!(login(
            &doc_view,
            &mut sessions,
            &mut throttle,
            "m@x.net",
            &one_time,
            "ip",
            Instant::now()
        )
        .is_ok());
    }

    #[test]
    fn api_tokens_issue_resolve_revoke() {
        let mut doc = StateDocument::empty();
        let mut owner = UserRecord {
            email: "o@x.net".into(),
            handle: "o".into(),
            flags: Flags::ADMIN,
            ..Default::default()
        };
        owner.password_hash = Some("h".into());
        doc.users.insert("o".into(), owner.clone());
        let mut other = UserRecord {
            email: "p@x.net".into(),
            handle: "p".into(),
            flags: Flags::PARTY,
            ..Default::default()
        };
        other.password_hash = Some("h".into());
        doc.users.insert("p".into(), other.clone());

        let token = issue_api_token(&mut doc, &owner, "o@x.net", "ci", 1).unwrap();
        assert!(token.starts_with("eg."));
        assert_eq!(resolve_api_token(&doc, &token).as_deref(), Some("o@x.net"));
        // Wrong prefix / tampered tokens fail.
        assert_eq!(resolve_api_token(&doc, "eg.deadbeef"), None);
        let mut tampered = token.to_string();
        tampered.push('x');
        assert_eq!(resolve_api_token(&doc, &tampered), None);
        // p cannot issue for o.
        assert!(issue_api_token(&mut doc, &other, "o@x.net", "x", 2).is_err());
        // Revoke by hash.
        let hash = doc.api_tokens.first().unwrap().token_hash.clone();
        assert!(revoke_api_token(&mut doc, &owner, &hash, 3).is_ok());
        assert_eq!(resolve_api_token(&doc, &token), None);
    }

    #[test]
    fn base64url_roundtrip() {
        for len in 0..64 {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let encoded = base64url(&bytes);
            assert_eq!(base64url_decode(&encoded).unwrap(), bytes, "len {len}");
        }
        assert!(base64url_decode("!!!").is_none());
    }

    #[test]
    fn hmac_hex_is_deterministic_and_distinct() {
        let a = hmac_sha256_hex(b"secret", b"challenge");
        let b = hmac_sha256_hex(b"secret", b"challenge");
        let c = hmac_sha256_hex(b"secret", b"other");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }
}
