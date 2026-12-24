//! Leaf-side tandem actor: handshake, keepalive with RTT, and the
//! inbound/outbound APIs the bot runtime consumes.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;

use crate::codec::Frame;
use crate::session::{self, SessionEvent};

/// How often the leaf pings the hub (application level, on top of
/// SSH-level keepalives).
pub const LEAF_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Handshake must complete within this window.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Identity/version the leaf announces.
#[derive(Debug, Clone)]
pub struct LeafIdentity {
    pub nick: String,
    pub buildts: u64,
    pub commit: String,
    pub fflags: u64,
}

/// Leaf actor tunables (intervals are injectable for tests).
#[derive(Debug, Clone)]
pub struct LeafOptions {
    pub ping_interval: Duration,
    pub handshake_timeout: Duration,
}

impl Default for LeafOptions {
    fn default() -> Self {
        Self {
            ping_interval: LEAF_PING_INTERVAL,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        }
    }
}

/// Events from the leaf actor to the bot runtime.
#[derive(Debug, Clone)]
pub enum LeafTandemEvent {
    /// Handshake completed: the hub introduced itself and the net.
    Linked {
        hub_nick: String,
        hub_version: Option<(u64, String, u64, String)>,
        known_bots: Vec<String>,
    },
    /// A frame arrived (post-handshake, non-keepalive).
    Frame(Box<Frame>),
    /// Keepalive round-trip measured.
    Rtt { millis: u64 },
    /// A line was dropped (oversized/malformed).
    DroppedLine { reason: String },
    /// The session ended; the transport loop reconnects.
    Unlinked { reason: String },
}

/// A running leaf tandem session. `outbound` sends frames to the hub;
/// [`LeafSession::stop`] shuts everything down.
pub struct LeafSession {
    /// Send frames to the hub (console, notes, log forwarding…).
    pub outbound: mpsc::Sender<Frame>,
    events: mpsc::Receiver<LeafTandemEvent>,
    tasks: Vec<JoinHandle<()>>,
}

impl LeafSession {
    pub async fn next_event(&mut self) -> Option<LeafTandemEvent> {
        self.events.recv().await
    }

    /// Stop the session: cancel the pumps, then drain events.
    pub async fn stop(mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
        while self.events.recv().await.is_some() {}
    }
}

/// Run the leaf side of tandem/2 over a duplex stream (the SSH tandem
/// channel turned into a stream). Returns immediately; the first event
/// is `Linked` on handshake success or `Unlinked` on failure.
pub async fn run_leaf<S>(stream: S, identity: LeafIdentity, options: LeafOptions) -> LeafSession
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader_half, mut writer_half) = tokio::io::split(stream);
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Frame>(64);
    // Runtime-facing event stream, fed by the main task below.
    let (events_tx, main_rx) = mpsc::channel::<LeafTandemEvent>(64);

    let writer_task: JoinHandle<()> = tokio::spawn(async move {
        while let Some(frame) = outbound_rx.recv().await {
            if session::write_frame(&mut writer_half, &frame)
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let (raw_tx, mut raw_rx) = mpsc::channel::<SessionEvent>(64);
    let reader_task: JoinHandle<()> = tokio::spawn(async move {
        let _ = session::pump_reader(reader_half, raw_tx).await;
    });

    let pending_pings: Arc<Mutex<HashMap<u64, Instant>>> = Arc::new(Mutex::new(HashMap::new()));

    // Keepalive pinger (first tick skipped so handshake goes first).
    let ping_out = outbound_tx.clone();
    let ping_pending = Arc::clone(&pending_pings);
    let ping_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(options.ping_interval);
        interval.tick().await;
        let mut next_id: u64 = 0;
        loop {
            interval.tick().await;
            next_id = next_id.wrapping_add(1);
            {
                let mut pending = ping_pending.lock().await;
                pending.insert(next_id, Instant::now());
            }
            if ping_out.send(Frame::ping(next_id)).await.is_err() {
                break;
            }
        }
    });

    let out = outbound_tx.clone();
    let main_task = tokio::spawn(async move {
        let handshake_timeout = options.handshake_timeout;
        // --- Handshake: v, tb, then await the hub's v/tb[/n…]el. ---
        let version = Frame::version(identity.buildts, &identity.commit, identity.fflags, "leaf");
        if out.send(version).await.is_err()
            || out.send(Frame::this_bot(&identity.nick)).await.is_err()
        {
            return;
        }

        let mut hub_nick: Option<String> = None;
        let mut hub_version = None;
        let mut saw_version = false;
        let mut known_bots = Vec::new();
        let handshake_deadline = tokio::time::Instant::now()
            .checked_add(handshake_timeout)
            .unwrap_or_else(tokio::time::Instant::now);
        loop {
            let event = tokio::time::timeout_at(handshake_deadline, raw_rx.recv()).await;
            let event = match event {
                Ok(event) => event,
                Err(_) => {
                    let _ = events_tx
                        .send(LeafTandemEvent::Unlinked {
                            reason: "handshake timed out".to_string(),
                        })
                        .await;
                    return;
                }
            };
            let frame = match event {
                Some(SessionEvent::Frame(frame)) => frame,
                Some(SessionEvent::DroppedLine { reason, .. }) => {
                    let _ = events_tx
                        .send(LeafTandemEvent::DroppedLine { reason })
                        .await;
                    continue;
                }
                None => {
                    let _ = events_tx
                        .send(LeafTandemEvent::Unlinked {
                            reason: "stream closed during handshake".to_string(),
                        })
                        .await;
                    return;
                }
            };
            if !saw_version {
                match frame.as_version() {
                    Some(version) => {
                        hub_version = Some(version);
                        saw_version = true;
                        continue;
                    }
                    None => {
                        let _ = events_tx
                            .send(LeafTandemEvent::Unlinked {
                                reason: format!("expected `v` handshake, got `{}`", frame.code),
                            })
                            .await;
                        return;
                    }
                }
            }
            if let Some(nick) = frame.as_this_bot() {
                hub_nick = Some(nick.to_string());
            }
            if let Some((nick, _via)) = frame.as_new_bot() {
                known_bots.push(nick);
                continue;
            }
            if frame.code == "el" {
                if let Some(nick) = hub_nick {
                    let _ = events_tx
                        .send(LeafTandemEvent::Linked {
                            hub_nick: nick,
                            hub_version,
                            known_bots,
                        })
                        .await;
                } else {
                    let _ = events_tx
                        .send(LeafTandemEvent::Unlinked {
                            reason: "handshake ended without `tb`".to_string(),
                        })
                        .await;
                }
                break;
            }
            // Other frames during the burst (e.g. po) are ignored.
        }

        // --- Steady state. ---
        while let Some(event) = raw_rx.recv().await {
            match event {
                SessionEvent::DroppedLine { reason, .. } => {
                    let _ = events_tx
                        .send(LeafTandemEvent::DroppedLine { reason })
                        .await;
                }
                SessionEvent::Frame(frame) => {
                    if let Some(id) = frame.as_ping() {
                        let _ = out.send(Frame::pong(id)).await;
                        continue;
                    }
                    if frame.code == "po" {
                        if let Some(id) = frame.arg(0).and_then(|id| id.parse::<u64>().ok()) {
                            let sent = {
                                let mut pending = pending_pings.lock().await;
                                pending.remove(&id)
                            };
                            if let Some(sent) = sent {
                                let millis =
                                    u64::try_from(sent.elapsed().as_millis()).unwrap_or(u64::MAX);
                                let _ = events_tx.send(LeafTandemEvent::Rtt { millis }).await;
                            }
                        }
                        continue;
                    }
                    if frame.code == "bye" {
                        let _ = events_tx
                            .send(LeafTandemEvent::Unlinked {
                                reason: frame.arg(0).unwrap_or("bye").to_string(),
                            })
                            .await;
                        break;
                    }
                    let _ = events_tx
                        .send(LeafTandemEvent::Frame(Box::new(frame)))
                        .await;
                }
            }
        }
        let _ = events_tx
            .send(LeafTandemEvent::Unlinked {
                reason: "stream closed".to_string(),
            })
            .await;
    });

    LeafSession {
        outbound: outbound_tx,
        events: main_rx,
        tasks: vec![writer_task, reader_task, ping_task, main_task],
    }
}
