//! IRC-side challenge-response auth (openspec change `add-web-auth`;
//! docs/ARCHITECTURE.md §10.2): `auth?` discovery, `auth <password>`
//! (hostmask-matched), `+auth <hmac>` with
//! HMAC-SHA256(per-account IRC secret, challenge), 60-second idle
//! expiry, and a long ignore for bad responses. The wire binding to
//! PRIVMSG hooks lands with `add-irc-client`; this module is the
//! pure, testable state machine.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use rand::Rng;

use egregore_store::doc::StateDocument;
use egregore_store::users;

use crate::auth::{constant_time_eq, hmac_sha256_hex};

/// Authenticated sessions expire after this idle time.
pub const IRC_AUTH_IDLE: Duration = Duration::from_secs(60);

/// A bad challenge response ignores the source for this long.
pub const BAD_AUTH_IGNORE: Duration = Duration::from_secs(60 * 60);

/// Challenge length (wraith parity: 50 chars).
const CHALLENGE_LEN: usize = 50;

/// The per-account IRC secret's SET key.
pub const IRC_SECRET_KEY: &str = "ircsecret";

/// One pending challenge for a source hostmask.
#[derive(Debug, Clone)]
pub struct Challenge {
    pub challenge: String,
    pub email: String,
    pub issued: Instant,
}

/// The IRC auth state machine.
#[derive(Debug, Default)]
pub struct IrcAuth {
    challenges: HashMap<String, Challenge>,
    authenticated: HashMap<String, (String, Instant)>,
    ignored_until: HashMap<String, Instant>,
}

impl IrcAuth {
    pub fn new() -> Self {
        Self::default()
    }

    /// `auth?` — discovery: does this hostmask map to an account with
    /// an IRC secret? Never reveals which.
    pub fn can_authenticate(&self, document: &StateDocument, userhost: &str) -> bool {
        if self.is_ignored(userhost, Instant::now()) {
            return false;
        }
        document
            .users
            .values()
            .any(|record| record.set.contains_key(IRC_SECRET_KEY))
            && users::recognize(document, userhost).is_some()
    }

    /// `auth <password>` — hostmask-matched password login. Starts a
    /// challenge when the account has an IRC secret configured.
    pub fn password_auth(
        &mut self,
        document: &StateDocument,
        userhost: &str,
        password: &str,
        now: Instant,
    ) -> Result<String, String> {
        if self.is_ignored(userhost, now) {
            return Err("ignored".to_string());
        }
        let Some(handle) = users::recognize(document, userhost) else {
            return Err("no account matches your hostmask".to_string());
        };
        let Some(record) = document.user(&handle) else {
            return Err("no account matches your hostmask".to_string());
        };
        let ok = record
            .password_hash
            .as_ref()
            .map(|hash| egregore_core::crypto::verify_password(password, hash).unwrap_or(false))
            .unwrap_or(false);
        if !ok {
            return Err("bad password".to_string());
        }
        if !record.set.contains_key(IRC_SECRET_KEY) {
            // Plain password auth: an authenticated session directly.
            self.authenticated
                .insert(userhost.to_string(), (record.email.clone(), now));
            return Ok("authenticated (password)".to_string());
        }
        // Issue a challenge for the HMAC round.
        Ok(self.issue_challenge(userhost, &record.email, now))
    }

    /// Issue (or reissue) a challenge for a source.
    pub fn issue_challenge(&mut self, userhost: &str, email: &str, now: Instant) -> String {
        let challenge = random_challenge();
        self.challenges.insert(
            userhost.to_string(),
            Challenge {
                challenge: challenge.clone(),
                email: email.to_string(),
                issued: now,
            },
        );
        format!("challenge {challenge}")
    }

    /// `+auth <hmac>` — verify the HMAC-SHA256 of the outstanding
    /// challenge under the account's IRC secret. On success the
    /// source becomes authenticated; on failure it is ignored for a
    /// long time.
    pub fn challenge_response(
        &mut self,
        document: &StateDocument,
        userhost: &str,
        response_hex: &str,
        now: Instant,
    ) -> Result<String, String> {
        if self.is_ignored(userhost, now) {
            return Err("ignored".to_string());
        }
        let Some(pending) = self.challenges.remove(userhost) else {
            return Err("no outstanding challenge (say `auth <password>` first)".to_string());
        };
        if now.duration_since(pending.issued) > IRC_AUTH_IDLE {
            return Err("challenge expired".to_string());
        }
        let Some(record) = document.user_by_email(&pending.email) else {
            return Err("account vanished".to_string());
        };
        let Some(secret) = record.set.get(IRC_SECRET_KEY) else {
            return Err("no irc secret".to_string());
        };
        let expected = hmac_sha256_hex(secret.as_bytes(), pending.challenge.as_bytes());
        if !constant_time_eq(expected.as_bytes(), response_hex.as_bytes()) {
            self.ignored_until.insert(
                userhost.to_string(),
                now.checked_add(BAD_AUTH_IGNORE).unwrap_or(now),
            );
            return Err("bad response — ignoring you for an hour".to_string());
        }
        self.authenticated
            .insert(userhost.to_string(), (pending.email, now));
        Ok("authenticated (challenge)".to_string())
    }

    /// Whether the source is currently authenticated (60 s idle
    /// expiry), and to whom.
    pub fn authenticated_as(&mut self, userhost: &str, now: Instant) -> Option<String> {
        let (email, seen) = self.authenticated.get(userhost)?.clone();
        if now.duration_since(seen) > IRC_AUTH_IDLE {
            self.authenticated.remove(userhost);
            return None;
        }
        // Activity extends the session.
        if let Some(entry) = self.authenticated.get_mut(userhost) {
            entry.1 = now;
        }
        Some(email)
    }

    /// The flags of the authenticated account for RBAC decisions.
    pub fn authenticated_flags(&self, document: &StateDocument, userhost: &str) -> Option<u64> {
        let (email, _) = self.authenticated.get(userhost)?;
        document.user_by_email(email).map(|record| record.flags)
    }

    /// `unauth`.
    pub fn unauthenticate(&mut self, userhost: &str) {
        self.authenticated.remove(userhost);
        self.challenges.remove(userhost);
    }

    /// Whether the source is currently ignored.
    pub fn is_ignored(&self, userhost: &str, now: Instant) -> bool {
        self.ignored_until
            .get(userhost)
            .map(|until| now < *until)
            .unwrap_or(false)
    }

    /// Sweep expired state (idle sessions, stale challenges, ended
    /// ignores). Returns counts reaped.
    pub fn sweep(&mut self, now: Instant) -> (usize, usize, usize) {
        let sessions_before = self.authenticated.len();
        self.authenticated
            .retain(|_, (_, seen)| now.duration_since(*seen) <= IRC_AUTH_IDLE);
        let challenges_before = self.challenges.len();
        self.challenges
            .retain(|_, challenge| now.duration_since(challenge.issued) <= IRC_AUTH_IDLE);
        let ignores_before = self.ignored_until.len();
        self.ignored_until.retain(|_, until| now < *until);
        (
            sessions_before.saturating_sub(self.authenticated.len()),
            challenges_before.saturating_sub(self.challenges.len()),
            ignores_before.saturating_sub(self.ignored_until.len()),
        )
    }

    /// Whether an authenticated source holds a flag bit (RBAC).
    pub fn has_flag(&self, document: &StateDocument, userhost: &str, flag: u64) -> bool {
        self.authenticated_flags(document, userhost)
            .map(|flags| flags & flag != 0)
            .unwrap_or(false)
    }
}

fn random_challenge() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..CHALLENGE_LEN)
        .map(|_| {
            let index = usize::try_from(rng.gen::<u32>())
                .unwrap_or(0)
                .checked_rem(ALPHABET.len().max(1))
                .unwrap_or(0);
            char::from(ALPHABET.get(index).copied().unwrap_or(b'a'))
        })
        .collect()
}

/// The expected HMAC for a challenge under a secret (test/helper and
/// the shipped client scripts' reference).
pub fn expected_response(secret: &str, challenge: &str) -> String {
    hmac_sha256_hex(secret.as_bytes(), challenge.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use egregore_core::mask;
    use egregore_store::doc::{Flags, UserRecord};

    fn doc() -> StateDocument {
        let mut doc = StateDocument::empty();
        let hash = egregore_core::crypto::hash_password("tavern lantern mosaic").unwrap();
        let mut record = UserRecord {
            email: "u@x.net".to_string(),
            handle: "u".to_string(),
            flags: Flags::OP,
            password_hash: Some(hash),
            ..Default::default()
        };
        record
            .set
            .insert(IRC_SECRET_KEY.to_string(), "s3cret-irc-key".to_string());
        record.hostmasks.push("*!*@trusted.example.net".to_string());
        doc.users.insert("u".to_string(), record);
        doc
    }

    const HOST: &str = "nick!user@trusted.example.net";

    #[test]
    fn discovery_requires_known_hostmask() {
        let document = doc();
        let auth = IrcAuth::new();
        assert!(auth.can_authenticate(&document, HOST));
        assert!(!auth.can_authenticate(&document, "x!y@unknown.net"));
    }

    #[test]
    fn password_then_challenge_roundtrip() {
        let document = doc();
        let mut auth = IrcAuth::new();
        let now = Instant::now();
        // Wrong password rejected.
        assert!(auth.password_auth(&document, HOST, "wrong", now).is_err());
        // Right password yields a challenge.
        let reply = auth
            .password_auth(&document, HOST, "tavern lantern mosaic", now)
            .unwrap();
        let challenge = reply.strip_prefix("challenge ").unwrap().to_string();
        assert_eq!(challenge.len(), 50);
        // Correct HMAC authenticates.
        let response = expected_response("s3cret-irc-key", &challenge);
        assert!(auth
            .challenge_response(&document, HOST, &response, now)
            .is_ok());
        assert_eq!(auth.authenticated_as(HOST, now).as_deref(), Some("u@x.net"));
        assert!(auth.has_flag(&document, HOST, Flags::OP));
        assert!(!auth.has_flag(&document, HOST, Flags::ADMIN));
        // unauth clears.
        auth.unauthenticate(HOST);
        assert_eq!(auth.authenticated_as(HOST, now), None);
    }

    #[test]
    fn replay_and_bad_responses_are_ignored_long() {
        let document = doc();
        let mut auth = IrcAuth::new();
        let now = Instant::now();
        let reply = auth
            .password_auth(&document, HOST, "tavern lantern mosaic", now)
            .unwrap();
        let challenge = reply.strip_prefix("challenge ").unwrap().to_string();
        let response = expected_response("s3cret-irc-key", &challenge);
        assert!(auth
            .challenge_response(&document, HOST, &response, now)
            .is_ok());

        // Replay for a fresh challenge: the old response must fail and
        // trigger the long ignore (spec scenario).
        let reply = auth
            .password_auth(&document, HOST, "tavern lantern mosaic", now)
            .unwrap();
        let challenge2 = reply.strip_prefix("challenge ").unwrap().to_string();
        assert_ne!(challenge, challenge2);
        assert!(auth
            .challenge_response(&document, HOST, &response, now)
            .is_err());
        assert!(auth.is_ignored(HOST, now + Duration::from_secs(3000)));
        assert!(!auth.is_ignored(HOST, now + BAD_AUTH_IGNORE + Duration::from_secs(5)));
        // While ignored, even the correct flow is refused.
        assert!(auth
            .password_auth(&document, HOST, "tavern lantern mosaic", now)
            .is_err());
    }

    #[test]
    fn idle_expiry_sweeps() {
        let document = doc();
        let mut auth = IrcAuth::new();
        let now = Instant::now();
        let reply = auth
            .password_auth(&document, HOST, "tavern lantern mosaic", now)
            .unwrap();
        let challenge = reply.strip_prefix("challenge ").unwrap().to_string();
        let response = expected_response("s3cret-irc-key", &challenge);
        // Respond after the idle window: the challenge is stale.
        assert!(auth
            .challenge_response(&document, HOST, &response, now + IRC_AUTH_IDLE * 2)
            .is_err());
        // Authenticated sessions idle out.
        let reply = auth
            .password_auth(&document, HOST, "tavern lantern mosaic", now)
            .unwrap();
        let challenge = reply.strip_prefix("challenge ").unwrap().to_string();
        let response = expected_response("s3cret-irc-key", &challenge);
        assert!(auth
            .challenge_response(&document, HOST, &response, now)
            .is_ok());
        assert_eq!(
            auth.authenticated_as(HOST, now + IRC_AUTH_IDLE * 2),
            None,
            "session expired"
        );
        // A fresh session idles out via the sweeper (no query first).
        let reply = auth
            .password_auth(&document, HOST, "tavern lantern mosaic", now)
            .unwrap();
        let challenge = reply.strip_prefix("challenge ").unwrap().to_string();
        let response = expected_response("s3cret-irc-key", &challenge);
        assert!(auth
            .challenge_response(&document, HOST, &response, now)
            .is_ok());
        let reaped = auth.sweep(now + IRC_AUTH_IDLE * 2);
        assert!(reaped.0 >= 1);
    }

    #[test]
    fn mask_matching_via_core() {
        // The machine leans on core's matcher: comma normalization and
        // CIDR masks behave through recognize().
        let mut document = doc();
        let record = document.users.get_mut("u").unwrap();
        record.hostmasks.push("*!*@198.51.100.0/24".to_string());
        let mut auth = IrcAuth::new();
        let now = Instant::now();
        let host = "n!u@198.51.100.9";
        let reply = auth.password_auth(&document, host, "tavern lantern mosaic", now);
        assert!(reply.is_ok(), "CIDR hostmask recognized");
        let bare = mask::mask_match("*!*@198.51.100.0/24", "n!u@198.51.100.9");
        assert!(bare.is_some());
    }
}
