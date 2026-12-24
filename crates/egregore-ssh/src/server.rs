//! Hub-side SSH server (docs/ARCHITECTURE.md §8.1).
//!
//! One accept loop, one `run_stream` session per connection. Policy:
//! Ed25519-only keys, curve25519-sha256 KEX, AEAD ciphers only,
//! publickey-only auth against the hot-reloaded authorized_keys store,
//! no pty/X11/agent/forwarding, and only the three botnet subsystems
//! (`tandem`, `egregore-sync@egregore`, `egregore-update@egregore`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use russh::cipher::{self, Name as CipherName};
use russh::client;
use russh::kex::{self, Name as KexName};
use russh::keys::Algorithm;
use russh::keys::PrivateKey;
use russh::server::{Auth, Handle as SessionHandle, Handler, Session};
use russh::Preferred;
use russh::{ChannelId, Disconnect};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::authorized_keys::AuthorizedKeys;
use crate::fingerprint;

/// The subsystems a leaf may open, multiplexed on one SSH connection.
pub const SUBSYSTEM_TANDEM: &str = "tandem";
pub const SUBSYSTEM_SYNC: &str = "egregore-sync@egregore";
pub const SUBSYSTEM_UPDATE: &str = "egregore-update@egregore";

/// Allowed subsystems.
const SUBSYSTEMS: [&str; 3] = [SUBSYSTEM_TANDEM, SUBSYSTEM_SYNC, SUBSYSTEM_UPDATE];

/// SSH-level keepalive cadence (docs/ARCHITECTURE.md §8.1).
pub const KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Events emitted by the server for the hub runtime (logs, audit, and
/// eventually the tandem/state consumers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubEvent {
    /// A leaf authenticated successfully: `user` is the full SSH user
    /// (`handle[/nick]`), `handle` the authorized_keys comment.
    LeafAuthenticated {
        user: String,
        handle: String,
        fingerprint: String,
    },
    /// A public key was rejected (unknown, handle mismatch, or a
    /// non-Ed25519 key the store refused).
    AuthRejected {
        user: String,
        fingerprint: String,
        reason: String,
    },
    /// A second session for the same user displaced the first.
    SessionDisplaced { user: String, reason: String },
    /// A leaf opened one of the botnet subsystems.
    SubsystemOpened { user: String, subsystem: String },
    /// A subsystem request was refused (unknown name, or the tandem
    /// hub is not consuming links).
    SubsystemRefused { user: String, subsystem: String },
    /// Data arrived on a non-actor botnet subsystem (tandem/sync
    /// bytes go to the [`SubsystemLink`] feeds instead).
    ChannelData {
        user: String,
        subsystem: String,
        bytes: Vec<u8>,
    },
    /// A connection-level request was refused (pty, X11, agent,
    /// shell/exec, forwarding).
    RequestRefused { user: String, kind: &'static str },
    /// A leaf connection ended.
    LeafDisconnected { user: String },
    /// The accept loop survived an error on one connection.
    ConnectionError { detail: String },
}

/// Whether an SSH user string may authenticate with a key authorized
/// for `handle`: either the bare handle, or `handle/nick` (one
/// connection per bot on a multi-bot leaf).
fn user_matches_authorized(user: &str, authorized: &str) -> bool {
    if user == authorized {
        return true;
    }
    match user.strip_prefix(authorized) {
        Some(rest) => match rest.strip_prefix('/') {
            Some(nick) => !nick.is_empty() && !nick.contains('/'),
            None => false,
        },
        None => false,
    }
}

/// Build the restricted server config for a host key.
// Field-by-field configuration over `Default` is the idiomatic russh
// setup; the struct has a dozen tunables we keep default.
#[allow(clippy::field_reassign_with_default)]
pub fn server_config(hostkey: PrivateKey) -> Arc<russh::server::Config> {
    let mut config = russh::server::Config::default();
    config.keys = vec![hostkey];
    let mut methods = russh::MethodSet::empty();
    methods.push(russh::MethodKind::PublicKey);
    config.methods = methods;
    config.auth_rejection_time = std::time::Duration::from_secs(1);
    config.keepalive_interval = Some(KEEPALIVE_INTERVAL);
    config.keepalive_max = 3;
    config.inactivity_timeout = Some(std::time::Duration::from_secs(600));
    config.nodelay = true;
    // MACs are only used with non-AEAD ciphers; we only offer AEAD
    // ciphers, so the default MAC list is never negotiated.
    config.preferred = Preferred {
        kex: std::borrow::Cow::Borrowed(&[kex::CURVE25519]),
        key: std::borrow::Cow::Borrowed(&[Algorithm::Ed25519]),
        cipher: std::borrow::Cow::Borrowed(&[cipher::AES_256_GCM, cipher::CHACHA20_POLY1305]),
        ..Preferred::default()
    };
    Arc::new(config)
}

/// A registered live session, recorded at auth time and used for
/// retirement when the connection ends.
#[derive(Debug, Clone)]
struct Registered {
    user: String,
    generation: u64,
    session: SessionHandle,
}

/// Write side of one leaf's botnet subsystem channel (tandem or
/// sync): data frames and a graceful SSH-level disconnect.
/// Shape-compatible with the botnet crate's `LinkWriter` (adapted in
/// the binary crate).
pub struct ChannelWriter {
    session: SessionHandle,
    channel: ChannelId,
}

impl ChannelWriter {
    fn new(session: SessionHandle, channel: ChannelId) -> Self {
        Self { session, channel }
    }

    /// Write raw bytes to the leaf's subsystem channel.
    pub async fn write(&self, bytes: &[u8]) -> Result<(), String> {
        self.session
            .data(self.channel, russh::CryptoVec::from(bytes))
            .await
            .map_err(|_| "subsystem channel write failed".to_string())
    }

    /// Disconnect the whole SSH session (the consumer dropped the link).
    pub async fn disconnect(&self, reason: String) {
        let _ = self
            .session
            .disconnect(Disconnect::ByApplication, reason, "en".to_string())
            .await;
    }
}

/// A live botnet subsystem channel offered to the hub runtime
/// (tandem → the tandem hub actor; sync → the state sync engine):
/// the auth user (`handle[/nick]`), the subsystem name, a byte reader
/// fed by the SSH data callback, and the channel writer.
pub struct SubsystemLink {
    pub user: String,
    pub subsystem: String,
    pub reader: mpsc::Receiver<Vec<u8>>,
    pub writer: std::sync::Arc<ChannelWriter>,
}

/// Shared server state: the authorized_keys store and the live-session
/// registry used for one-session-per-handle displacement.
#[derive(Debug)]
pub struct Shared {
    pub keys: Mutex<AuthorizedKeys>,
    sessions: Mutex<HashMap<String, Registered>>,
    generation: std::sync::atomic::AtomicU64,
}

impl Shared {
    pub fn new(keys: AuthorizedKeys) -> Self {
        Self {
            keys: Mutex::new(keys),
            sessions: Mutex::new(HashMap::new()),
            generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Register an authenticated session, displacing any live session
    /// for the same user (`handle[/nick]` — sibling bots on one leaf
    /// coexist; a duplicate of the same user does not). Returns the
    /// registration and the displaced session's reason (if any).
    async fn register_session(
        &self,
        user: &str,
        session: SessionHandle,
    ) -> (Registered, Option<String>) {
        let generation = self
            .generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let registered = Registered {
            user: user.to_string(),
            generation,
            session,
        };
        let displaced = {
            let mut sessions = match self.sessions.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            sessions.insert(user.to_string(), registered.clone())
        };
        let reason = match displaced {
            Some(old) => {
                let reason = "displaced by a newer session for this user";
                let _ = old
                    .session
                    .disconnect(
                        Disconnect::ByApplication,
                        reason.to_string(),
                        "en".to_string(),
                    )
                    .await;
                Some(reason.to_string())
            }
            None => None,
        };
        (registered, reason)
    }

    /// Remove a session registration if it is still the current
    /// generation (a newer session for the same user must survive).
    fn retire_session(&self, registered: &Registered) {
        let mut sessions = match self.sessions.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(current) = sessions.get(&registered.user) {
            if current.generation == registered.generation {
                sessions.remove(&registered.user);
            }
        }
    }
}

/// Per-connection handler.
struct ConnHandler {
    shared: Arc<Shared>,
    events: mpsc::Sender<HubEvent>,
    links: mpsc::Sender<SubsystemLink>,
    user: Option<String>,
    subsystems: HashMap<ChannelId, String>,
    /// Byte feeds for open hub-consumed channels (one per channel).
    feeds: HashMap<ChannelId, mpsc::Sender<Vec<u8>>>,
    /// The auth-time registration, read by the session task on exit.
    registered: Arc<Mutex<Option<Registered>>>,
}

impl Handler for ConnHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &russh::keys::PublicKey,
    ) -> Result<Auth, Self::Error> {
        let fp = fingerprint::sha256(public_key);
        // Scope the lock: nothing may hold it across an await.
        let lookup = {
            let keys = match self.shared.keys.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            keys.lookup(public_key).map(str::to_string)
        };
        match lookup.as_deref() {
            Some(authorized) if user_matches_authorized(user, authorized) => {
                let _ = self
                    .events
                    .send(HubEvent::LeafAuthenticated {
                        user: user.to_string(),
                        handle: authorized.to_string(),
                        fingerprint: fp,
                    })
                    .await;
                self.user = Some(user.to_string());
                Ok(Auth::Accept)
            }
            Some(authorized) => {
                let _ = self
                    .events
                    .send(HubEvent::AuthRejected {
                        user: user.to_string(),
                        fingerprint: fp,
                        reason: format!(
                            "key is authorized for handle `{authorized}`, \
                             not `{user}`"
                        ),
                    })
                    .await;
                Ok(Auth::reject())
            }
            None => {
                let _ = self
                    .events
                    .send(HubEvent::AuthRejected {
                        user: user.to_string(),
                        fingerprint: fp,
                        reason: "key is not in authorized_keys".to_string(),
                    })
                    .await;
                Ok(Auth::reject())
            }
        }
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        if let Some(user) = self.user.clone() {
            let (registered, displaced) =
                self.shared.register_session(&user, session.handle()).await;
            if let Ok(mut guard) = self.registered.lock() {
                *guard = Some(registered);
            }
            if let Some(reason) = displaced {
                let _ = self
                    .events
                    .send(HubEvent::SessionDisplaced { user, reason })
                    .await;
            }
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<russh::server::Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        // Accept session channels; only known subsystems are usable
        // on them (see subsystem_request).
        Ok(true)
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let user = self.user.clone().unwrap_or_default();
        // Tandem, sync, and update are consumed by hub-side actors:
        // hand the channel over before confirming, so the consumer
        // has the link by the time the leaf sees the success.
        if name == SUBSYSTEM_TANDEM || name == SUBSYSTEM_SYNC || name == SUBSYSTEM_UPDATE {
            let (feed_tx, feed_rx) = mpsc::channel::<Vec<u8>>(64);
            let writer = std::sync::Arc::new(ChannelWriter::new(session.handle(), channel));
            let link = SubsystemLink {
                user: user.clone(),
                subsystem: name.to_string(),
                reader: feed_rx,
                writer,
            };
            if self.links.send(link).await.is_ok() {
                let _ = session.channel_success(channel);
                self.subsystems.insert(channel, name.to_string());
                self.feeds.insert(channel, feed_tx);
                let _ = self
                    .events
                    .send(HubEvent::SubsystemOpened {
                        user,
                        subsystem: name.to_string(),
                    })
                    .await;
            } else {
                let _ = session.channel_failure(channel);
                let _ = self
                    .events
                    .send(HubEvent::SubsystemRefused {
                        user,
                        subsystem: name.to_string(),
                    })
                    .await;
            }
            return Ok(());
        }
        if SUBSYSTEMS.contains(&name) {
            let _ = session.channel_success(channel);
            self.subsystems.insert(channel, name.to_string());
            let _ = self
                .events
                .send(HubEvent::SubsystemOpened {
                    user,
                    subsystem: name.to_string(),
                })
                .await;
        } else {
            let _ = session.channel_failure(channel);
            let _ = self
                .events
                .send(HubEvent::SubsystemRefused {
                    user,
                    subsystem: name.to_string(),
                })
                .await;
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(feed) = self.feeds.get(&channel) {
            let _ = feed.send(data.to_vec()).await;
            return Ok(());
        }
        if let Some(subsystem) = self.subsystems.get(&channel) {
            let _ = self
                .events
                .send(HubEvent::ChannelData {
                    user: self.user.clone().unwrap_or_default(),
                    subsystem: subsystem.clone(),
                    bytes: data.to_vec(),
                })
                .await;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Dropping the feed ends the reader: the consumer sees EOF.
        self.feeds.remove(&channel);
        self.subsystems.remove(&channel);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(channel, "pty", session).await
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _protocol: &str,
        _cookie: &str,
        _screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(channel, "x11", session).await
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let _ = session.channel_failure(channel);
        let _ = self
            .events
            .send(HubEvent::RequestRefused {
                user: self.user.clone().unwrap_or_default(),
                kind: "agent-forwarding",
            })
            .await;
        Ok(false)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(channel, "shell", session).await
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.refuse(channel, "exec", session).await
    }
}

impl ConnHandler {
    async fn refuse(
        &mut self,
        channel: ChannelId,
        kind: &'static str,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let _ = session.channel_failure(channel);
        let _ = self
            .events
            .send(HubEvent::RequestRefused {
                user: self.user.clone().unwrap_or_default(),
                kind,
            })
            .await;
        Ok(())
    }
}

/// Run the hub accept loop until the listener fails or `shutdown` fires.
/// Each connection is handled in its own task; a failing connection
/// never stops the loop.
pub async fn serve(
    listener: TcpListener,
    hostkey: PrivateKey,
    shared: Arc<Shared>,
    events: mpsc::Sender<HubEvent>,
    links: mpsc::Sender<SubsystemLink>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<()> {
    let config = server_config(hostkey);
    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    loop {
        let accepted = tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => accepted,
        };
        let (socket, _peer) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                let _ = events
                    .send(HubEvent::ConnectionError {
                        detail: err.to_string(),
                    })
                    .await;
                continue;
            }
        };
        // Hot-reload authorized_keys before each new connection.
        // Collect messages under the lock; send after dropping it.
        let reload_messages: Vec<String> = {
            let mut keys = match shared.keys.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let mut messages = Vec::new();
            if let Err(err) = keys.reload_if_changed() {
                messages.push(format!("authorized_keys reload failed: {err}"));
            }
            for warning in keys.warnings() {
                messages.push(format!("authorized_keys: {warning}"));
            }
            messages
        };
        for message in reload_messages {
            let _ = events
                .send(HubEvent::ConnectionError { detail: message })
                .await;
        }
        let registered: Arc<Mutex<Option<Registered>>> = Arc::new(Mutex::new(None));
        let handler = ConnHandler {
            shared: Arc::clone(&shared),
            events: events.clone(),
            links: links.clone(),
            user: None,
            subsystems: HashMap::new(),
            feeds: HashMap::new(),
            registered: Arc::clone(&registered),
        };
        match russh::server::run_stream(Arc::clone(&config), socket, handler).await {
            Ok(running) => {
                let shared = Arc::clone(&shared);
                let events = events.clone();
                let slot = registered;
                tasks.push(tokio::spawn(async move {
                    if let Err(err) = running.await {
                        let _ = events
                            .send(HubEvent::ConnectionError {
                                detail: format!("session ended: {err}"),
                            })
                            .await;
                    }
                    // Scope the lock: retire + event without holding it
                    // across an await.
                    let registration = match slot.lock() {
                        Ok(guard) => guard.clone(),
                        Err(poisoned) => poisoned.into_inner().clone(),
                    };
                    if let Some(reg) = registration {
                        shared.retire_session(&reg);
                        let _ = events
                            .send(HubEvent::LeafDisconnected { user: reg.user })
                            .await;
                    }
                }));
            }
            Err(err) => {
                let _ = events
                    .send(HubEvent::ConnectionError {
                        detail: format!("handshake failed: {err}"),
                    })
                    .await;
            }
        }
        // Reap finished tasks opportunistically to bound memory.
        tasks.retain(|task| !task.is_finished());
    }
    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

/// Convenience for tests and tools: the client-side config used by the
/// leaf connector (kept here so both ends share the same policy).
// See server_config() for the field_reassign rationale.
#[allow(clippy::field_reassign_with_default)]
pub fn leaf_client_config() -> Arc<client::Config> {
    let mut config = client::Config::default();
    config.keepalive_interval = Some(KEEPALIVE_INTERVAL);
    config.keepalive_max = 3;
    config.inactivity_timeout = Some(std::time::Duration::from_secs(600));
    config.preferred = Preferred {
        kex: std::borrow::Cow::Borrowed(&[kex::CURVE25519]),
        key: std::borrow::Cow::Borrowed(&[Algorithm::Ed25519]),
        cipher: std::borrow::Cow::Borrowed(&[cipher::AES_256_GCM, cipher::CHACHA20_POLY1305]),
        ..Preferred::default()
    };
    Arc::new(config)
}

/// Re-export a cipher name list for diagnostics.
pub fn offered_ciphers() -> Vec<CipherName> {
    vec![cipher::AES_256_GCM, cipher::CHACHA20_POLY1305]
}

/// Re-export the offered kex for diagnostics.
pub fn offered_kex() -> Vec<KexName> {
    vec![kex::CURVE25519]
}

#[cfg(test)]
mod tests {
    use super::user_matches_authorized;

    #[test]
    fn user_handle_matching() {
        assert!(user_matches_authorized("leaf-a", "leaf-a"));
        assert!(user_matches_authorized("leaf-a/rewound", "leaf-a"));
        // Empty or multi-slash nick suffixes and prefix games fail.
        assert!(!user_matches_authorized("leaf-a/", "leaf-a"));
        assert!(!user_matches_authorized("leaf-a//x", "leaf-a"));
        assert!(!user_matches_authorized("leaf-a/b/c", "leaf-a"));
        assert!(!user_matches_authorized("leaf-ab", "leaf-a"));
        assert!(!user_matches_authorized("xleaf-a", "leaf-a"));
        assert!(!user_matches_authorized("x/leaf-a", "leaf-a"));
        assert!(!user_matches_authorized("", "leaf-a"));
    }
}
