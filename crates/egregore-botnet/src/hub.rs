//! Hub-side tandem actor: link registry, handshake enforcement,
//! topology announcements, anti-spoof routing, and keepalives.
//!
//! Architecture: per-link IO shims (reader → frames, writer ← frames)
//! feed one core task through a tagged channel. The core owns the
//! registry exclusively — no locks, no races, deterministic ordering.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::codec::{self, Frame};

/// Handshake must complete within this window.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// How often the hub pings each link.
const HUB_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Minimum spacing between imposter alerts per link.
const ALERT_INTERVAL: Duration = Duration::from_secs(10);

/// Console/log frames are relayed to every other link in addition to
/// being delivered to the hub runtime. Coordination frames (`gi`
/// requests, `mr` shares, `df` deflags) ride the same relay: leaves
/// speak to the whole net and responders self-elect.
const BROADCAST_CODES: [&str; 12] = [
    "a", "aw", "c", "ct", "df", "gi", "i", "j", "lo", "mr", "nc", "pt",
];

/// Hub identity/version announced to links.
#[derive(Debug, Clone)]
pub struct HubIdentity {
    pub nick: String,
    pub buildts: u64,
    pub commit: String,
    pub fflags: u64,
}

/// Hub actor tunables (intervals are injectable for tests).
#[derive(Debug, Clone)]
pub struct HubOptions {
    pub ping_interval: Duration,
    pub handshake_timeout: Duration,
}

impl Default for HubOptions {
    fn default() -> Self {
        Self {
            ping_interval: HUB_PING_INTERVAL,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        }
    }
}

/// A link's write side: raw bytes out to one leaf's tandem channel.
pub trait LinkWriter: Send + Sync {
    fn write_bytes<'a>(
        &'a self,
        bytes: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>;

    /// Tear the transport down once the core drops the link (e.g.
    /// disconnect the SSH session). Real writers override this; the
    /// default is a no-op for in-memory test pipes.
    fn disconnect<'a>(
        &'a self,
        _reason: String,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(std::future::ready(()))
    }
}

/// A write side for anything `AsyncWrite + Unpin` (tests, streams).
pub struct StreamWriter<W: tokio::io::AsyncWrite + Unpin + Send> {
    writer: tokio::sync::Mutex<W>,
}

impl<W> StreamWriter<W>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    pub fn new(writer: W) -> Self {
        Self {
            writer: tokio::sync::Mutex::new(writer),
        }
    }
}

impl<W> LinkWriter for StreamWriter<W>
where
    W: tokio::io::AsyncWrite + Unpin + Send,
{
    fn write_bytes<'a>(
        &'a self,
        bytes: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt;
            let mut writer = self.writer.lock().await;
            writer.write_all(bytes).await.map_err(|err| err.to_string())
        })
    }
}

/// Events from the hub actor to the hub runtime.
#[derive(Debug, Clone)]
pub enum HubTandemEvent {
    BotUp {
        nick: String,
        version: Option<(u64, String, u64, String)>,
    },
    BotDown {
        nick: String,
        reason: String,
    },
    Displaced {
        nick: String,
    },
    Frame {
        from: String,
        frame: Box<Frame>,
    },
    ImposterBlocked {
        link_nick: String,
        claimed: String,
    },
    HandshakeFailed {
        user: String,
        reason: String,
    },
    DroppedLine {
        nick: String,
        reason: String,
    },
    Rtt {
        nick: String,
        millis: u64,
    },
}

/// A link offered to the hub: the SSH auth user (`handle[/nick]`), a
/// byte reader (fed by the SSH data callback), and a writer.
pub struct Link {
    pub user: String,
    pub reader: mpsc::Receiver<Vec<u8>>,
    pub writer: Arc<dyn LinkWriter>,
}

enum CoreMsg {
    Attach(Link),
    Frame(u64, Frame),
    Drop(u64, String),
    Eof(u64),
    PingTick(u64),
    HandshakeTimeout(u64),
    /// Runtime-originated frame to one linked nick (sync engine:
    /// `s !` markers, share deltas, readiness acks).
    SendTo(String, Frame),
}

/// Clonable handle for directing frames into a running hub actor
/// (used by the replication engine: sync markers, share deltas).
#[derive(Clone)]
pub struct TandemHubSender {
    core_tx: mpsc::Sender<CoreMsg>,
}

impl TandemHubSender {
    /// Send a frame to one linked bot by nick. A missing nick is a
    /// silent no-op (the bot gets a full sync when it returns); an
    /// error means the actor stopped.
    pub async fn send_to(&self, nick: &str, frame: Frame) -> Result<(), String> {
        self.core_tx
            .send(CoreMsg::SendTo(nick.to_string(), frame))
            .await
            .map_err(|_| "tandem hub is stopped".to_string())
    }
}

/// Running hub actor handle.
pub struct TandemHub {
    pub attach: mpsc::Sender<Link>,
    events: mpsc::Receiver<HubTandemEvent>,
    sender: TandemHubSender,
    core: JoinHandle<()>,
    /// Cumulative anti-spoof counters per link nick (wraith
    /// fake-message parity): every spoofed-origin frame counts, even
    /// when the alert event is rate-limited.
    fake_counts: Arc<std::sync::Mutex<HashMap<String, u64>>>,
}

impl TandemHub {
    pub async fn next_event(&mut self) -> Option<HubTandemEvent> {
        self.events.recv().await
    }

    /// A clonable sender for runtime-directed frame delivery.
    pub fn sender(&self) -> TandemHubSender {
        self.sender.clone()
    }

    /// Send a frame to one linked bot by nick (returns an error if
    /// the actor stopped or the nick is not linked).
    pub async fn send_to(&self, nick: &str, frame: Frame) -> Result<(), String> {
        self.sender.send_to(nick, frame).await
    }

    /// The shared fake-message counter map (for debug surfaces that
    /// live outside this crate).
    pub fn fake_counts_shared(&self) -> Arc<std::sync::Mutex<HashMap<String, u64>>> {
        Arc::clone(&self.fake_counts)
    }

    /// Cumulative fake-message (spoofed-origin) counts per link nick,
    /// sorted by nick. Survives link churn: counters are keyed by nick
    /// and never reset.
    pub fn fake_counts(&self) -> Vec<(String, u64)> {
        match self.fake_counts.lock() {
            Ok(counts) => {
                let mut rows: Vec<(String, u64)> = counts
                    .iter()
                    .map(|(nick, total)| ((*nick).clone(), *total))
                    .collect();
                rows.sort();
                rows
            }
            Err(poisoned) => poisoned.into_inner().drain().collect(),
        }
    }

    /// Stop the actor: cancel the core task and drain events.
    pub async fn stop(self) {
        let TandemHub {
            attach,
            mut events,
            sender,
            core,
            fake_counts,
        } = self;
        drop(attach);
        drop(sender);
        drop(fake_counts);
        core.abort();
        let _ = core.await;
        while events.recv().await.is_some() {}
    }
}

/// Run the hub actor.
pub async fn run_hub(identity: HubIdentity, options: HubOptions) -> TandemHub {
    let (attach_tx, attach_rx) = mpsc::channel::<Link>(16);
    let (core_tx, core_rx) = mpsc::channel::<CoreMsg>(256);
    let (events_tx, events_rx) = mpsc::channel(256);
    let fake_counts = Arc::new(std::sync::Mutex::new(HashMap::new()));

    let core = tokio::spawn(core_task(
        identity,
        options,
        attach_rx,
        core_tx.clone(),
        core_rx,
        events_tx,
        Arc::clone(&fake_counts),
    ));

    TandemHub {
        attach: attach_tx,
        events: events_rx,
        sender: TandemHubSender { core_tx },
        core,
        fake_counts,
    }
}

struct LinkState {
    user: String,
    nick: Option<String>,
    outbound: mpsc::Sender<Frame>,
    version: Option<(u64, String, u64, String)>,
    pending_ping: Option<Instant>,
    next_ping_id: u64,
    last_alert: Option<Instant>,
}

async fn core_task(
    identity: HubIdentity,
    options: HubOptions,
    mut attach_rx: mpsc::Receiver<Link>,
    core_tx: mpsc::Sender<CoreMsg>,
    mut core_rx: mpsc::Receiver<CoreMsg>,
    events: mpsc::Sender<HubTandemEvent>,
    fake_counts: Arc<std::sync::Mutex<HashMap<String, u64>>>,
) {
    let mut links: HashMap<u64, LinkState> = HashMap::new();
    let mut next_link_id: u64 = 0;

    loop {
        let msg = tokio::select! {
            link = attach_rx.recv() => match link {
                Some(link) => CoreMsg::Attach(link),
                None => break,
            },
            msg = core_rx.recv() => match msg {
                Some(msg) => msg,
                None => continue,
            },
        };
        match msg {
            CoreMsg::Attach(link) => {
                let options = options.clone();
                next_link_id = next_link_id.wrapping_add(1);
                let link_id = next_link_id;
                let (outbound_tx, outbound_rx) = mpsc::channel::<Frame>(64);
                let writer = Arc::clone(&link.writer);
                tokio::spawn(writer_pump(outbound_rx, writer));
                let frame_tx = core_tx.clone();
                let reader = link.reader;
                tokio::spawn(reader_pump(link_id, reader, frame_tx));
                let timeout_tx = core_tx.clone();
                tokio::spawn(handshake_timer(
                    link_id,
                    timeout_tx,
                    options.handshake_timeout,
                ));
                links.insert(
                    link_id,
                    LinkState {
                        user: link.user,
                        nick: None,
                        outbound: outbound_tx,
                        version: None,
                        pending_ping: None,
                        next_ping_id: 0,
                        last_alert: None,
                    },
                );
            }
            CoreMsg::HandshakeTimeout(link_id) => {
                let stalled = links
                    .get(&link_id)
                    .map(|state| state.nick.is_none())
                    .unwrap_or(false);
                if stalled {
                    let user = links
                        .get(&link_id)
                        .map(|state| state.user.clone())
                        .unwrap_or_default();
                    let _ = events
                        .send(HubTandemEvent::HandshakeFailed {
                            user,
                            reason: "handshake timed out".to_string(),
                        })
                        .await;
                    remove_link(&mut links, link_id, false).await;
                }
            }
            CoreMsg::PingTick(link_id) => {
                let ready = links
                    .get(&link_id)
                    .map(|state| state.nick.is_some())
                    .unwrap_or(false);
                if !ready {
                    continue;
                }
                if let Some(state) = links.get_mut(&link_id) {
                    state.next_ping_id = state.next_ping_id.wrapping_add(1);
                    state.pending_ping = Some(Instant::now());
                    let ping = Frame::ping(state.next_ping_id);
                    let _ = state.outbound.send(ping).await;
                }
            }
            CoreMsg::Drop(link_id, reason) => {
                if let Some(state) = links.get(&link_id) {
                    let nick = display_nick(state);
                    let _ = events
                        .send(HubTandemEvent::DroppedLine { nick, reason })
                        .await;
                }
            }
            CoreMsg::Eof(link_id) => {
                if let Some(state) = links.get(&link_id) {
                    let nick = display_nick(state);
                    let _ = events
                        .send(HubTandemEvent::BotDown {
                            nick,
                            reason: "link closed".to_string(),
                        })
                        .await;
                }
                remove_link(&mut links, link_id, true).await;
            }
            CoreMsg::Frame(link_id, frame) => {
                handle_frame(
                    &mut links,
                    &identity,
                    &options,
                    &core_tx,
                    &events,
                    &fake_counts,
                    link_id,
                    frame,
                )
                .await;
            }
            CoreMsg::SendTo(nick, frame) => {
                // Runtime-directed delivery: silent no-op when the
                // nick is not linked (it gets a full sync when it
                // returns instead).
                if let Some(state) = links
                    .values()
                    .find(|state| state.nick.as_deref() == Some(nick.as_str()))
                {
                    let _ = state.outbound.send(frame).await;
                }
            }
        }
    }
}

fn display_nick(state: &LinkState) -> String {
    state.nick.clone().unwrap_or_else(|| state.user.clone())
}

async fn writer_pump(mut outbound: mpsc::Receiver<Frame>, writer: Arc<dyn LinkWriter>) {
    while let Some(frame) = outbound.recv().await {
        let mut line = frame.render();
        line.push('\n');
        if writer.write_bytes(line.as_bytes()).await.is_err() {
            break;
        }
    }
    // The core dropped the link (displacement, handshake failure,
    // shutdown) — close the transport so the leaf reconnects instead
    // of idling on a dead session.
    writer
        .disconnect("link removed by the hub".to_string())
        .await;
}

async fn reader_pump(
    link_id: u64,
    mut reader: mpsc::Receiver<Vec<u8>>,
    core: mpsc::Sender<CoreMsg>,
) {
    let mut carry = String::new();
    let mut buffer = Vec::new();
    while reader.recv_many(&mut buffer, 16).await > 0 {
        for bytes in buffer.drain(..) {
            match std::str::from_utf8(&bytes) {
                Ok(text) => carry.push_str(text),
                Err(_) => {
                    let _ = core
                        .send(CoreMsg::Drop(link_id, "invalid UTF-8".to_string()))
                        .await;
                    continue;
                }
            }
            while let Some(newline) = carry.find('\n') {
                let after = newline
                    .checked_add(1)
                    .and_then(|start| carry.get(start..))
                    .unwrap_or("");
                let line = carry.get(..newline).unwrap_or("").to_string();
                carry = after.to_string();
                match codec::parse_line(&line) {
                    Ok(frame) => {
                        let _ = core.send(CoreMsg::Frame(link_id, frame)).await;
                    }
                    Err(err) => {
                        let _ = core.send(CoreMsg::Drop(link_id, err.to_string())).await;
                    }
                }
            }
            if carry.len() > codec::MAX_LINE {
                let _ = core
                    .send(CoreMsg::Drop(link_id, "oversized line".to_string()))
                    .await;
                carry.clear();
            }
        }
    }
    let _ = core.send(CoreMsg::Eof(link_id)).await;
}

async fn handshake_timer(link_id: u64, core: mpsc::Sender<CoreMsg>, timeout: Duration) {
    tokio::time::sleep(timeout).await;
    let _ = core.send(CoreMsg::HandshakeTimeout(link_id)).await;
}

/// Remove a link; when `announce`, broadcast `un` to the others.
async fn remove_link(links: &mut HashMap<u64, LinkState>, link_id: u64, announce: bool) {
    if let Some(state) = links.remove(&link_id) {
        if announce {
            if let Some(nick) = &state.nick {
                let un = Frame::unlinked(nick);
                for other in links.values() {
                    // Only completed links: a handshaking link must not
                    // see `un` before its own `v` (it does not know
                    // the departed bot yet anyway — its intro burst
                    // simply will not include it).
                    if other.nick.is_some() {
                        let _ = other.outbound.send(un.clone()).await;
                    }
                }
            }
        }
        // Dropping `state` drops the last outbound sender, ending the
        // writer pump for this link.
    }
}

async fn handle_frame(
    links: &mut HashMap<u64, LinkState>,
    identity: &HubIdentity,
    options: &HubOptions,
    core_tx: &mpsc::Sender<CoreMsg>,
    events: &mpsc::Sender<HubTandemEvent>,
    fake_counts: &Arc<std::sync::Mutex<HashMap<String, u64>>>,
    link_id: u64,
    frame: Frame,
) {
    // ---------- Handshake phase: `v`, then `tb`. ----------
    let (handshaking, user) = match links.get(&link_id) {
        Some(state) => (state.nick.is_none(), state.user.clone()),
        None => return,
    };
    if handshaking {
        let already_versioned = links
            .get(&link_id)
            .map(|state| state.version.is_some())
            .unwrap_or(false);
        if !already_versioned {
            match frame.as_version() {
                Some(version) => {
                    if let Some(state) = links.get_mut(&link_id) {
                        state.version = Some(version);
                    }
                    return;
                }
                None => {
                    let _ = events
                        .send(HubTandemEvent::HandshakeFailed {
                            user,
                            reason: format!("expected `v` handshake, got `{}`", frame.code),
                        })
                        .await;
                    remove_link(links, link_id, false).await;
                    return;
                }
            }
        }
        let Some(nick) = frame.as_this_bot().map(str::to_string) else {
            // Extra frames before `tb` are ignored.
            return;
        };
        // If the SSH user carries a nick suffix, they must match.
        if let Some((_, expected)) = user.rsplit_once('/') {
            if expected != nick {
                let reason = format!(
                    "tb nick `{nick}` does not match the SSH user \
                     suffix `{expected}`"
                );
                let _ = events
                    .send(HubTandemEvent::HandshakeFailed { user, reason })
                    .await;
                remove_link(links, link_id, false).await;
                return;
            }
        }
        // Displace any existing link with the same nick.
        let displaced_id = links
            .iter()
            .find(|(_, other)| other.nick.as_deref() == Some(nick.as_str()))
            .map(|(id, _)| *id);
        if let Some(old_id) = displaced_id {
            if old_id != link_id {
                if let Some(old) = links.get(&old_id) {
                    let _ = old
                        .outbound
                        .send(Frame::bye("displaced by a newer session"))
                        .await;
                }
                remove_link(links, old_id, false).await;
                let _ = events
                    .send(HubTandemEvent::Displaced { nick: nick.clone() })
                    .await;
            }
        }
        let (outbound, version_info) = match links.get_mut(&link_id) {
            Some(state) => (state.outbound.clone(), state.version.clone()),
            None => return,
        };
        // Introduce the net: v, tb, n*, el.
        let _ = outbound
            .send(Frame::version(
                identity.buildts,
                &identity.commit,
                identity.fflags,
                "hub",
            ))
            .await;
        let _ = outbound.send(Frame::this_bot(&identity.nick)).await;
        for other in links.values() {
            if let Some(other_nick) = &other.nick {
                let _ = outbound
                    .send(Frame::new_bot(other_nick, &identity.nick))
                    .await;
            }
        }
        let _ = outbound.send(Frame::end_link()).await;
        // Announce the new bot to completed links only: a link still
        // handshaking must not receive `n` before its own `v` (it
        // learns the full net — this bot included — from its intro
        // burst when its handshake completes).
        let announcement = Frame::new_bot(&nick, &identity.nick);
        for other in links.values() {
            if other.nick.is_some() {
                let _ = other.outbound.send(announcement.clone()).await;
            }
        }
        if let Some(state) = links.get_mut(&link_id) {
            state.nick = Some(nick.clone());
        }
        // Per-link keepalive ticker through the core.
        let ticker_tx = core_tx.clone();
        let ping_interval = options.ping_interval;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(ping_interval);
            interval.tick().await;
            loop {
                interval.tick().await;
                if ticker_tx.send(CoreMsg::PingTick(link_id)).await.is_err() {
                    break;
                }
            }
        });
        let _ = events
            .send(HubTandemEvent::BotUp {
                nick,
                version: version_info,
            })
            .await;
        return;
    }

    // ---------- Steady state. ----------
    let nick = match links.get(&link_id).and_then(|state| state.nick.clone()) {
        Some(nick) => nick,
        None => return,
    };

    if let Some(id) = frame.as_ping() {
        if let Some(state) = links.get(&link_id) {
            let _ = state.outbound.send(Frame::pong(id)).await;
        }
        return;
    }
    if frame.code == "po" {
        let elapsed = links
            .get_mut(&link_id)
            .and_then(|state| state.pending_ping.take())
            .map(|sent| sent.elapsed());
        if let Some(elapsed) = elapsed {
            let millis = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
            let _ = events.send(HubTandemEvent::Rtt { nick, millis }).await;
        }
        return;
    }
    if frame.code == "bye" {
        let reason = frame.arg(0).unwrap_or("bye").to_string();
        let _ = events
            .send(HubTandemEvent::BotDown {
                nick: nick.clone(),
                reason,
            })
            .await;
        remove_link(links, link_id, true).await;
        return;
    }

    // Anti-spoof: origin-first codes must claim the sending link.
    if codec::ORIGIN_FIRST_CODES.contains(&frame.code.as_str()) {
        if let Some(claimed) = frame.arg(0).and_then(Frame::origin_nick) {
            if claimed != nick {
                // Every spoofed frame counts (fake-message counter);
                // only the alert event is rate-limited.
                if let Ok(mut counts) = fake_counts.lock() {
                    let entry = counts.entry(nick.clone()).or_insert(0);
                    *entry = entry.saturating_add(1);
                }
                let now = Instant::now();
                let report = match links.get(&link_id).and_then(|state| state.last_alert) {
                    None => true,
                    Some(last) => now.duration_since(last) >= ALERT_INTERVAL,
                };
                if report {
                    if let Some(state) = links.get_mut(&link_id) {
                        state.last_alert = Some(now);
                    }
                    let _ = events
                        .send(HubTandemEvent::ImposterBlocked {
                            link_nick: nick.clone(),
                            claimed: claimed.to_string(),
                        })
                        .await;
                }
                return;
            }
        }
    }

    // Relay broadcast-family frames to every other registered link.
    if BROADCAST_CODES.contains(&frame.code.as_str()) {
        for other in links.values() {
            if other.nick.is_some() {
                let _ = other.outbound.send(frame.clone()).await;
            }
        }
    }

    let _ = events
        .send(HubTandemEvent::Frame {
            from: nick,
            frame: Box::new(frame),
        })
        .await;
}
