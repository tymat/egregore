//! Leaf-side SSH client (docs/ARCHITECTURE.md §8.1): outbound-only,
//! pinned host keys (no trust-on-first-use), ordered hub failover with
//! bounded exponential backoff and jitter, and the three multiplexed
//! subsystem channels.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use thiserror::Error;

use crate::fingerprint;
use crate::server;

/// Events emitted by the leaf connector for the bot runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafEvent {
    /// Connection attempt to a hub failed.
    ConnectFailed { hub: String, detail: String },
    /// The hub presented a key that does not match the pin.
    HostKeyMismatch {
        hub: String,
        pinned_fingerprint: String,
        presented_fingerprint: String,
    },
    /// Authentication was rejected by the hub.
    AuthRejected { hub: String },
    /// Connected, authenticated, and all subsystems opened.
    Connected {
        hub: String,
        subsystems: Vec<String>,
    },
    /// The connection ended; reconnect will follow.
    Disconnected { hub: String, detail: String },
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("cannot connect to {hub}: {detail}")]
    Connect { hub: String, detail: String },
    #[error(
        "hub `{hub}` presented host key {presented_fingerprint} but the \
         config pins {pinned_fingerprint} — refusing (no \
         trust-on-first-use)"
    )]
    HostKeyMismatch {
        hub: String,
        pinned_fingerprint: String,
        presented_fingerprint: String,
    },
    #[error("hub `{hub}` rejected our public key (not in authorized_keys?)")]
    AuthRejected { hub: String },
    #[error("hub `{hub}` refused a botnet subsystem: {subsystem}")]
    SubsystemRefused { hub: String, subsystem: String },
    #[error("SSH error on `{hub}`: {source}")]
    Ssh {
        hub: String,
        #[source]
        source: russh::Error,
    },
    #[error("invalid pinned hostkey base64 for `{hub}`: {detail}")]
    BadPin { hub: String, detail: String },
}

/// A live connection to a hub with all three subsystem channels open.
pub struct HubConnection {
    pub hub: String,
    handle: client::Handle<PinHandler>,
    tandem: Option<russh::Channel<russh::client::Msg>>,
    sync: Option<russh::Channel<russh::client::Msg>>,
    update: Option<russh::Channel<russh::client::Msg>>,
}

impl std::fmt::Debug for HubConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubConnection")
            .field("hub", &self.hub)
            .field("alive", &self.is_alive())
            .finish_non_exhaustive()
    }
}

impl HubConnection {
    /// Open an additional session channel (e.g. to request a
    /// subsystem the runtime wants to probe).
    pub async fn open_session_channel(
        &self,
    ) -> Result<russh::Channel<russh::client::Msg>, russh::Error> {
        self.handle.channel_open_session().await
    }

    /// Take the tandem channel out (the tandem actor consumes it as a
    /// stream). Only available once per connection.
    pub fn take_tandem(&mut self) -> Option<russh::Channel<russh::client::Msg>> {
        self.tandem.take()
    }

    /// Take the sync channel out (the state-sync reader consumes it
    /// as a stream). Only available once per connection.
    pub fn take_sync(&mut self) -> Option<russh::Channel<russh::client::Msg>> {
        self.sync.take()
    }

    /// Take the update channel out (the fleet-update receiver
    /// consumes it as a stream). Only available once per connection.
    pub fn take_update(&mut self) -> Option<russh::Channel<russh::client::Msg>> {
        self.update.take()
    }

    /// Send raw bytes on the tandem control channel (tests and
    /// diagnostics; the tandem actor writes through the taken stream).
    pub async fn tandem_data(&self, bytes: &[u8]) -> Result<(), String> {
        match &self.tandem {
            Some(channel) => channel.data(bytes).await.map_err(|err| err.to_string()),
            None => Err("tandem channel already taken".to_string()),
        }
    }

    /// SSH-level keepalive.
    pub async fn keepalive(&self) -> Result<(), russh::Error> {
        self.handle.send_keepalive(true).await
    }

    /// Gracefully disconnect the whole session.
    pub async fn disconnect(&self, reason: &str) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, reason, "en")
            .await;
    }

    /// Whether the underlying session is still alive.
    pub fn is_alive(&self) -> bool {
        !self.handle.is_closed()
    }
}

struct PinHandler {
    pinned: PublicKey,
    mismatch_note: Arc<Mutex<Option<String>>>,
}

impl client::Handler for PinHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        if server_public_key == &self.pinned {
            return Ok(true);
        }
        let note = format!(
            "pinned {} but hub presented {}",
            fingerprint::sha256(&self.pinned),
            fingerprint::sha256(server_public_key),
        );
        if let Ok(mut guard) = self.mismatch_note.lock() {
            *guard = Some(note);
        }
        Ok(false)
    }
}

/// Connect to one hub: verify the pinned host key, authenticate with
/// the leaf private key as `user`, and open the three subsystems.
pub async fn connect_hub(
    hub_host: &str,
    hub_port: u16,
    pinned_hostkey_base64: &str,
    user: &str,
    privkey: PrivateKey,
) -> Result<HubConnection, ClientError> {
    let hub = format!("{hub_host}:{hub_port}");
    let expected_line = format!("ssh-ed25519 {pinned_hostkey_base64}");
    let pinned = PublicKey::from_openssh(&expected_line).map_err(|err| ClientError::BadPin {
        hub: hub.clone(),
        detail: err.to_string(),
    })?;

    let mismatch_note: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let handler = PinHandler {
        pinned: pinned.clone(),
        mismatch_note: Arc::clone(&mismatch_note),
    };
    let config = server::leaf_client_config();
    let mut handle = client::connect(config, hub.as_str(), handler)
        .await
        .map_err(|err| {
            if let Ok(guard) = mismatch_note.lock() {
                if let Some(note) = guard.as_ref() {
                    let (pinned_fingerprint, presented_fingerprint) = split_pin_note(note);
                    return ClientError::HostKeyMismatch {
                        hub: hub.clone(),
                        pinned_fingerprint,
                        presented_fingerprint,
                    };
                }
            }
            ClientError::Connect {
                hub: hub.clone(),
                detail: err.to_string(),
            }
        })?;

    let auth_key = PrivateKeyWithHashAlg::new(Arc::new(privkey), None);
    let auth = handle
        .authenticate_publickey(user.to_string(), auth_key)
        .await
        .map_err(|err| ClientError::Ssh {
            hub: hub.clone(),
            source: err,
        })?;
    if !matches!(auth, russh::client::AuthResult::Success) {
        return Err(ClientError::AuthRejected { hub });
    }

    let mut subsystems = Vec::with_capacity(3);
    let mut channels = Vec::with_capacity(3);
    for name in [
        server::SUBSYSTEM_TANDEM,
        server::SUBSYSTEM_SYNC,
        server::SUBSYSTEM_UPDATE,
    ] {
        let channel = handle
            .channel_open_session()
            .await
            .map_err(|err| ClientError::Ssh {
                hub: hub.clone(),
                source: err,
            })?;
        channel
            .request_subsystem(true, name)
            .await
            .map_err(|err| ClientError::Ssh {
                hub: hub.clone(),
                source: err,
            })?;
        subsystems.push(name.to_string());
        channels.push(channel);
    }

    Ok(HubConnection {
        hub,
        handle,
        tandem: Some(channels.remove(0)),
        sync: Some(channels.remove(0)),
        update: Some(channels.remove(0)),
    })
}

fn split_pin_note(note: &str) -> (String, String) {
    // Format: "pinned <fp> but hub presented <fp>"
    let parts: Vec<&str> = note.split_whitespace().collect();
    let pinned = parts
        .get(1)
        .map(|value| (*value).to_string())
        .unwrap_or_default();
    let presented = parts
        .get(5)
        .map(|value| (*value).to_string())
        .unwrap_or_default();
    (pinned, presented)
}

/// Bounded exponential backoff with ±20% jitter, capped at 60s.
#[derive(Debug, Clone, Default)]
pub struct FailoverBackoff {
    attempt: u32,
}

impl FailoverBackoff {
    const BASE_MS: u64 = 1_000;
    const MAX_MS: u64 = 60_000;

    pub fn next_delay(&mut self) -> Duration {
        let exp = self.attempt.min(6);
        let base = Self::BASE_MS
            .checked_shl(exp)
            .unwrap_or(Self::MAX_MS)
            .min(Self::MAX_MS);
        let jitter = jitter_percent(base, 20);
        self.attempt = self.attempt.saturating_add(1);
        Duration::from_millis(base.saturating_add(jitter))
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

/// Random value in `[-percent%, +percent%]` of `base`.
fn jitter_percent(base: u64, percent: u64) -> u64 {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let spread = base.saturating_mul(percent).checked_div(100).unwrap_or(0);
    if spread == 0 {
        return 0;
    }
    rng.gen_range(0..=spread.saturating_mul(2))
        .saturating_sub(spread)
}

/// Map a [`ClientError`] to the runtime-facing [`LeafEvent`] (used by
/// the binary crate's transport loop).
pub fn connect_error_event(err: &ClientError) -> LeafEvent {
    match err {
        ClientError::HostKeyMismatch {
            hub,
            pinned_fingerprint,
            presented_fingerprint,
        } => LeafEvent::HostKeyMismatch {
            hub: hub.clone(),
            pinned_fingerprint: pinned_fingerprint.clone(),
            presented_fingerprint: presented_fingerprint.clone(),
        },
        ClientError::AuthRejected { hub } => LeafEvent::AuthRejected { hub: hub.clone() },
        other => LeafEvent::ConnectFailed {
            hub: other.hub_name(),
            detail: other.to_string(),
        },
    }
}

impl ClientError {
    /// The `host:port` the failing operation targeted.
    pub fn hub_name(&self) -> String {
        match self {
            ClientError::Connect { hub, .. }
            | ClientError::HostKeyMismatch { hub, .. }
            | ClientError::AuthRejected { hub }
            | ClientError::SubsystemRefused { hub, .. }
            | ClientError::Ssh { hub, .. }
            | ClientError::BadPin { hub, .. } => hub.clone(),
        }
    }
}

/// Clone a private key by re-encoding it (russh keys are not `Clone`).
pub fn clone_key(key: &PrivateKey) -> PrivateKey {
    use russh::keys::ssh_key::LineEnding;
    match key.to_openssh(LineEnding::LF) {
        Ok(pem) => match PrivateKey::from_openssh(&pem) {
            Ok(clone) => clone,
            Err(_) => hostkey_fallback(),
        },
        Err(_) => hostkey_fallback(),
    }
}

fn hostkey_fallback() -> PrivateKey {
    // Re-encoding an in-memory key should never fail; if it somehow
    // does, generating a fresh key keeps the loop alive (it will fail
    // auth loudly rather than crash the leaf).
    crate::hostkey::generate()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_with_jitter_and_caps() {
        let mut backoff = FailoverBackoff::default();
        let first = backoff.next_delay().as_millis();
        assert!(
            (800..=1_200).contains(&first),
            "first backoff {first}ms outside 1s ± 20%"
        );
        for _ in 0..8 {
            let ms = backoff.next_delay().as_millis();
            assert!(ms <= 72_000, "backoff {ms}ms exceeded cap+jitter");
        }
    }

    #[test]
    fn backoff_resets() {
        let mut backoff = FailoverBackoff::default();
        for _ in 0..5 {
            let _ = backoff.next_delay();
        }
        backoff.reset();
        let ms = backoff.next_delay().as_millis();
        assert!(ms <= 1_200, "after reset backoff {ms}ms too large");
    }

    #[test]
    fn pin_note_split() {
        let (pinned, presented) = split_pin_note("pinned SHA256:aaa but hub presented SHA256:bbb");
        assert_eq!(pinned, "SHA256:aaa");
        assert_eq!(presented, "SHA256:bbb");
    }
}
