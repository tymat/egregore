//! The IRC client driver (openspec change `add-irc-client`): owns
//! one bot's connection lifecycle — pool rotation, registration,
//! capability wiring, the output scheduler, nick management, health
//! (ping/stoned), and the WHOX chain — exposing parsed events and a
//! command surface to the rest of the runtime.
//!
//! Channel enforcement, partyline, and CTCP cloaking live in later
//! changes; this driver emits the events they consume.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch};

use egregore_core::config::ServerEntry;

use crate::conn::{self, IrcStream};
use crate::features::ServerFeatures;
use crate::line::{self, Message, Prefix};
use crate::nick::{NickError, NickManager};
use crate::pool::ServerPool;
use crate::reader::LineReader;
use crate::scheduler::{Dest, Scheduler};
use crate::who::{WhoChain, WhoEntry};

/// PING cadence (wraith `server_check_lag`).
pub const PING_INTERVAL: Duration = Duration::from_secs(30);

/// Stoned-server deadline (wraith `stoned_timeout`).
pub const STONED_TIMEOUT: Duration = Duration::from_secs(500);

/// Budget from first byte to `001` (wraith: lastpingtime preset so
/// 30s remain of the 500s deadline).
const CONNECT_GRACE: Duration = Duration::from_secs(30);

/// ISON/MONITOR poll interval for nick regain (wraith `ison_time`).
pub const REGAIN_POLL: Duration = Duration::from_secs(10);

/// Events surfaced to the runtime.
#[derive(Debug)]
pub enum Event {
    /// 001 seen: negotiated features attached.
    Registered(Box<ServerFeatures>),
    /// Any parsed inbound line (after validation).
    Line(Message),
    /// WHOX member entry.
    Who(WhoEntry),
    /// End of WHO for a channel.
    WhoEnd(String),
    /// Nick accepted (registration or regain).
    Nick(String),
    /// Our nick changed underneath us (someone else took it).
    NickForced(String),
    /// Join/Part/Quit/Nick/Mode events are delivered as
    /// [`Event::Line`] for the channel engine to interpret.
    /// Connection-level diagnostics.
    Disconnected(String),
    /// Rotated to the next pool entry (jump or reconnect).
    Rotating(String),
    /// Observed lag in seconds.
    Lag(u64),
}

/// Commands into the driver.
#[derive(Debug)]
pub enum Command {
    /// Queue an outbound line.
    Send(Dest, String),
    /// Jump to a specific server (host or host:port).
    Jump(String),
    /// Release a held nick (`rn`).
    Release(String),
    /// Request a WHOX enumeration for a channel.
    Who(String),
    /// Update settings negotiated elsewhere (server pool override).
    SetServers(Vec<ServerEntry>),
    /// Shut the driver down (leaf stopping).
    Shutdown,
}

/// Driver configuration.
#[derive(Clone)]
pub struct ClientConfig {
    pub nick: String,
    pub jupenick: Option<String>,
    pub ident: String,
    pub realname: String,
    pub pool: Vec<ServerEntry>,
    /// Self-manage DEAF (+D) when the ircd supports it.
    pub use_deaf: bool,
    /// Self-manage CALLERID (+g) when the ircd supports it.
    pub use_callerid: bool,
    /// Usermodes requested at registration (wraith `+iws`).
    pub usermodes: String,
    /// Test hooks: shrunken health timers.
    pub ping_interval: Duration,
    pub stoned_timeout: Duration,
    /// Wait between connect attempts (wraith `server-cycle-wait`).
    pub reconnect_wait: Duration,
    /// Traffic-accounting hook: called with (bytes, is_tx) for every
    /// line read from or written to the IRC server (payload bytes,
    /// excluding the CRLF on tx). None disables accounting.
    pub byte_hook: Option<std::sync::Arc<dyn Fn(u64, bool) + Send + Sync>>,
    /// Local address bound for outbound IRC (the bot's `host`
    /// setting — wraith vhost; a leading `+` in the config marks
    /// IPv6). None binds whatever the OS picks.
    pub vhost: Option<std::net::IpAddr>,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("nick", &self.nick)
            .field("jupenick", &self.jupenick)
            .field("ident", &self.ident)
            .field("realname", &self.realname)
            .field("pool", &self.pool)
            .field("use_deaf", &self.use_deaf)
            .field("use_callerid", &self.use_callerid)
            .field("usermodes", &self.usermodes)
            .field("ping_interval", &self.ping_interval)
            .field("stoned_timeout", &self.stoned_timeout)
            .field("reconnect_wait", &self.reconnect_wait)
            .field("byte_hook", &self.byte_hook.is_some())
            .field("vhost", &self.vhost)
            .finish()
    }
}

impl ClientConfig {
    pub fn new(nick: &str, pool: Vec<ServerEntry>) -> Self {
        ClientConfig {
            nick: nick.to_string(),
            jupenick: None,
            ident: "egregore".to_string(),
            realname: "Egregore".to_string(),
            pool,
            use_deaf: true,
            use_callerid: true,
            usermodes: "+iws".to_string(),
            ping_interval: PING_INTERVAL,
            stoned_timeout: STONED_TIMEOUT,
            reconnect_wait: crate::pool::DEFAULT_CYCLE_WAIT,
            byte_hook: None,
            vhost: None,
        }
    }
}

/// Bounded event queue capacity (add-reliability-rules): headroom for
/// a server flood while the consumer works through it; beyond this,
/// backpressure (never a drop, never unbounded growth).
const EVENT_QUEUE_CAP: usize = 4096;

/// Command queue capacity: advisory engine→driver commands; on
/// saturation they drop (counted) — state sync re-derives anything
/// lost.
const COMMAND_QUEUE_CAP: usize = 1024;

/// The driver's event sink: a bounded queue with backpressure and a
/// surfaced saturation counter (mode > chat prioritization lives in
/// the scheduler; this is the inbound side).
#[derive(Clone)]
struct EventSink {
    tx: mpsc::Sender<Event>,
    saturated: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl EventSink {
    /// Deliver one event. Fast path: lock-free try-send. Full queue:
    /// count the saturation, then apply backpressure — events are
    /// never dropped and memory never grows past the bound.
    async fn deliver(&self, event: Event) {
        use std::sync::atomic::Ordering::Relaxed;
        if let Err(err) = self.tx.try_send(event) {
            self.saturated.fetch_add(1, Relaxed);
            if let mpsc::error::TrySendError::Full(event) = err {
                let _ = self.tx.send(event).await;
            }
        }
    }

    /// How many times the queue was found full (the backpressure
    /// metric).
    fn saturation(&self) -> u64 {
        self.saturated.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// A running client driver handle.
pub struct IrcClient {
    events: Option<mpsc::Receiver<Event>>,
    commands: mpsc::Sender<Command>,
    command_saturation: std::sync::Arc<std::sync::atomic::AtomicU64>,
    event_sink: Option<EventSink>,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl IrcClient {
    /// Spawn the driver for one bot.
    pub fn spawn(config: ClientConfig) -> IrcClient {
        let (events_tx, events) = mpsc::channel(EVENT_QUEUE_CAP);
        let (commands_tx, commands_rx) = mpsc::channel(COMMAND_QUEUE_CAP);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let saturated = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let command_saturation = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let sink = EventSink {
            tx: events_tx,
            saturated: std::sync::Arc::clone(&saturated),
        };
        let task = tokio::spawn(run(config, sink.clone(), commands_rx, shutdown_rx));
        IrcClient {
            events: Some(events),
            commands: commands_tx,
            command_saturation,
            event_sink: Some(sink),
            shutdown: shutdown_tx,
            task,
        }
    }

    /// Saturation counters: (event backpressure events, dropped
    /// commands) — the bounded-queue surface (§14 metrics).
    pub fn queue_saturation(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        let events = self
            .event_sink
            .as_ref()
            .map(EventSink::saturation)
            .unwrap_or(0);
        let commands = self.command_saturation.load(Relaxed);
        (events, commands)
    }

    /// Take the event receiver (the driver keeps running; a dropped
    /// receiver means delivers become no-ops).
    pub fn take_events(&mut self) -> mpsc::Receiver<Event> {
        self.events
            .take()
            .unwrap_or_else(|| mpsc::channel(EVENT_QUEUE_CAP).1)
    }

    /// Send a command; a stopped driver swallows it. A full queue
    /// drops it (counted) — commands are advisory, state sync
    /// re-derives anything lost.
    pub fn send(&self, command: Command) {
        use std::sync::atomic::Ordering::Relaxed;
        if self.commands.try_send(command).is_err() {
            self.command_saturation.fetch_add(1, Relaxed);
        }
    }

    /// A cheap clonable handle for other tasks to send commands.
    pub fn handle(&self) -> ClientHandle {
        ClientHandle {
            commands: self.commands.clone(),
            saturation: std::sync::Arc::clone(&self.command_saturation),
            sink: self.event_sink.clone(),
        }
    }

    /// Borrow the event receiver (tests); after [`Self::take_events`]
    /// this yields an empty channel.
    pub fn events(&mut self) -> &mut mpsc::Receiver<Event> {
        self.events
            .get_or_insert_with(|| mpsc::channel(EVENT_QUEUE_CAP).1)
    }

    /// Stop the driver and await it.
    pub async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

/// The per-connection session state.
struct Session {
    features: ServerFeatures,
    scheduler: Scheduler,
    nicks: NickManager,
    who: WhoChain,
    /// Ping bookkeeping: (last ping sent, awaiting pong).
    awaiting_pong: bool,
    last_ping: std::time::Instant,
    /// Monotonic wall for ping timestamps.
    started: std::time::Instant,
    in_deaf: bool,
    in_callerid: bool,
    registered: bool,
    /// Whether the Registered event has been announced (fires after
    /// the first 005, or at end-of-MOTD when there is no 005).
    announced: bool,
    /// Config-sourced settings mirrored for the dispatcher.
    usermodes: String,
    deaf_config: bool,
    callerid_config: bool,
}

/// A clonable command handle into a running driver.
#[derive(Clone)]
pub struct ClientHandle {
    commands: mpsc::Sender<Command>,
    saturation: std::sync::Arc<std::sync::atomic::AtomicU64>,
    sink: Option<EventSink>,
}

impl ClientHandle {
    /// Send a command; a stopped driver swallows it. A full queue
    /// drops it (counted) — commands are advisory.
    pub fn send(&self, command: Command) {
        use std::sync::atomic::Ordering::Relaxed;
        if self.commands.try_send(command).is_err() {
            self.saturation.fetch_add(1, Relaxed);
        }
    }

    /// Saturation counters: (event backpressure hits, dropped
    /// commands) — the bounded-queue surface (§14 metrics).
    pub fn queue_saturation(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        let events = self.sink.as_ref().map(EventSink::saturation).unwrap_or(0);
        let commands = self.saturation.load(Relaxed);
        (events, commands)
    }
}

/// The driver main loop: connect → run → rotate, forever until
/// shutdown.
async fn run(
    config: ClientConfig,
    events: EventSink,
    mut commands: mpsc::Receiver<Command>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut pool = ServerPool::shuffled(config.pool.clone());
    let config = Arc::new(config);
    loop {
        if *shutdown.borrow() {
            break;
        }
        let Some((entry, wait)) = pool.advance() else {
            // Empty pool: wait and retry (misconfiguration is not a
            // crash).
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
            continue;
        };
        if !wait.is_zero() {
            events
                .deliver(Event::Rotating(format!(
                    "full pool cycle failed; waiting {}s",
                    wait.as_secs()
                )))
                .await;
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(wait) => {}
            }
        }
        events
            .deliver(Event::Rotating(format!("{}:{}", entry.host, entry.port)))
            .await;
        let stream = match conn::connect(&entry, config.vhost).await {
            Ok(stream) => stream,
            Err(err) => {
                pool.mark_failure();
                events
                    .deliver(Event::Disconnected(format!("connect: {err}")))
                    .await;
                continue;
            }
        };
        pool.mark_ok();
        // The session runs until it ends for any reason. The server
        // password rides along: wraith queues `PASS <pass>` ahead of
        // NICK/USER (servmsg.cc) — on services ircds (Libera, Ergo,
        // Atheme) the server password doubles as NickServ auth.
        let server_password = entry.password.clone();
        let outcome = run_session(
            Arc::clone(&config),
            stream,
            &events,
            &mut commands,
            &mut shutdown,
            &mut pool,
            server_password,
        )
        .await;
        let reason = match outcome {
            SessionEnd::Shutdown => break,
            SessionEnd::Stoned(reason) => reason,
            SessionEnd::Fatal(reason) => reason,
            SessionEnd::Eof => "eof".to_string(),
        };
        events.deliver(Event::Disconnected(reason)).await;
        // Wraith `server_secondly` reconnect gating: wait the cycle
        // time before the next attempt.
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(config.reconnect_wait) => {}
        }
    }
}

/// Why a session ended.
enum SessionEnd {
    Shutdown,
    Stoned(String),
    Fatal(String),
    Eof,
}

/// One connection's lifetime.
async fn run_session(
    config: Arc<ClientConfig>,
    stream: IrcStream,
    events: &EventSink,
    commands: &mut mpsc::Receiver<Command>,
    shutdown: &mut watch::Receiver<bool>,
    pool: &mut ServerPool,
    server_password: Option<String>,
) -> SessionEnd {
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = LineReader::new(read_half);
    let scheduler = Scheduler::new();
    let mut nicks = NickManager::new(&config.nick);
    nicks.set_jupenick(config.jupenick.clone());
    let mut session = Session {
        features: ServerFeatures::default(),
        scheduler,
        nicks,
        who: WhoChain::new(),
        awaiting_pong: false,
        // Pre-001 budget: 30s of the stoned deadline.
        last_ping: std::time::Instant::now()
            .checked_sub(config.stoned_timeout.saturating_sub(CONNECT_GRACE))
            .unwrap_or_else(std::time::Instant::now),
        started: std::time::Instant::now(),
        in_deaf: false,
        in_callerid: false,
        registered: false,
        usermodes: config.usermodes.clone(),
        deaf_config: config.use_deaf,
        callerid_config: config.use_callerid,
        announced: false,
    };
    // Registration goes out through the scheduler (wraith queues
    // PASS/NICK/USER on DP_MODE); PASS only when a server password is
    // configured, and strictly first.
    if let Some(password) = server_password.as_deref() {
        let _ = session.scheduler.enqueue(
            Dest::MODE,
            &format!("PASS {password}"),
            std::time::Instant::now(),
        );
    }
    let _ = session.scheduler.enqueue(
        Dest::MODE,
        &format!("NICK {}", session.nicks.current()),
        std::time::Instant::now(),
    );
    let _ = session.scheduler.enqueue(
        Dest::MODE,
        &format!("USER {} 0 * :{}", config.ident, config.realname),
        std::time::Instant::now(),
    );

    let mut tick_interval = tokio::time::interval(crate::scheduler::DEQ_RATE);
    tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut ping_interval = tokio::time::interval(config.ping_interval);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut regain_poll = tokio::time::interval(REGAIN_POLL);
    regain_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut conflict_poll = tokio::time::interval(Duration::from_secs(10));

    let end: SessionEnd = loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break SessionEnd::Shutdown;
                }
            }
            command = commands.recv() => {
                match command {
                    Some(Command::Send(dest, line)) => {
                        let _ = session.scheduler.enqueue(dest, &line, std::time::Instant::now());
                    }
                    Some(Command::Jump(target)) => {
                        if pool.jump_to(&target) {
                            break SessionEnd::Stoned(format!("jump to {target}"));
                        }
                    }
                    Some(Command::Release(nick)) => {
                        if let Some(swap) = session.nicks.release(&nick) {
                            let _ = session.scheduler.enqueue(
                                Dest::MODE_NEXT, &format!("NICK {swap}"), std::time::Instant::now());
                        }
                    }
                    Some(Command::Who(channel)) => {
                        for line in session.who.request(&channel) {
                            let _ = session.scheduler.enqueue(
                                Dest::MODE, &line, std::time::Instant::now());
                        }
                    }
                    Some(Command::SetServers(entries)) => {
                        pool.replace(entries);
                    }
                    Some(Command::Shutdown) => break SessionEnd::Shutdown,
                    None => break SessionEnd::Shutdown,
                }
            }
            _ = tick_interval.tick() => {
                let now = std::time::Instant::now();
                for line in session.scheduler.tick(now) {
                    if write_half.write_all(format!("{line}\r\n").as_bytes()).await.is_err() {
                        break;
                    }
                    if let Some(hook) = config.byte_hook.as_ref() {
                        hook(line.len() as u64, true);
                    }
                }
            }
            _ = ping_interval.tick() => {
                if session.registered && !session.awaiting_pong {
                    let ts = session.started.elapsed().as_secs();
                    let _ = session.scheduler.enqueue(
                        Dest::MODE, &format!("PING :{ts}"), std::time::Instant::now());
                    session.awaiting_pong = true;
                    session.last_ping = std::time::Instant::now();
                } else if session.awaiting_pong
                    && session.last_ping.elapsed() >= config.stoned_timeout
                {
                    break SessionEnd::Stoned("server got stoned; jumping".to_string());
                }
            }
            _ = regain_poll.tick() => {
                if session.registered && session.nicks.regain_ready(std::time::Instant::now()) {
                    if session.features.monitor.is_some() {
                        // MONITOR pushes 731 when a watched nick
                        // drops; nothing to poll.
                    } else if let Some(regain) = session.nicks.watch_list().first() {
                        let _ = session.scheduler.enqueue(
                            Dest::SERVER, &format!("ISON {regain}"), std::time::Instant::now());
                    }
                }
            }
            _ = conflict_poll.tick() => {
                // DEAF/CALLERID 10s conflict resolution (wraith
                // `server_secondly`): drop +D when we need to hear
                // the net, take it back when we do not.
                if session.registered {
                    deaf_resolution(&mut session, events).await;
                }
            }
            line = reader.next_line() => {
                match line {
                    Ok(Some(text)) => {
                        if let Some(hook) = config.byte_hook.as_ref() {
                            hook(text.len() as u64, false);
                        }
                        // Untrusted posture: poison lines are dropped
                        // by the framer/parser; anything that parses
                        // is dispatched.
                        match line::parse_line(&text) {
                            Ok(message) => {
                                match dispatch(&mut session, events, message).await {
                                    LineOutcome::Continue => {}
                                    LineOutcome::Fatal(reason) => {
                                        break SessionEnd::Fatal(reason)
                                    }
                                }
                            }
                            Err(_) => continue,
                        }
                    }
                    Ok(None) => break SessionEnd::Eof,
                    Err(_) => break SessionEnd::Eof,
                }
            }
        }
    };
    // Reset every negotiated flag (spec: nothing leaks across
    // rotations).
    session.scheduler.reset();
    end
}

/// What a line decided.
enum LineOutcome {
    Continue,
    Fatal(String),
}

/// DEAF/CALLERID 10s conflict resolution: a floodbot (+f) or an
/// active auth channel needs the net audible; otherwise take +D
/// back. The need-chatter inputs (floodbot flag, auth activity)
/// belong to later changes — the driver runs the resolution with
/// what it knows and the channel engine can force a mode via
/// `Command::Send`.
async fn deaf_resolution(session: &mut Session, events: &EventSink) {
    let _ = events;
    let deaf = match session.features.deaf {
        Some(deaf) if session.in_deaf => Some(deaf),
        _ => None,
    };
    // No chatter need is knowable here yet: keep any +D taken. The
    // mode itself was set on 005; conflict resolution becomes
    // meaningful when the engine lands.
    let _ = deaf;
}

/// Parse + dispatch one inbound message.
async fn dispatch(session: &mut Session, events: &EventSink, message: Message) -> LineOutcome {
    let now = std::time::Instant::now();
    let command = message.command.clone();
    let params = message.params.clone();
    let prefix_nick = message
        .prefix
        .as_ref()
        .map(Prefix::source)
        .unwrap_or_default()
        .to_string();
    match command.as_str() {
        "PING" => {
            let token = params.first().cloned().unwrap_or_default();
            let _ = session
                .scheduler
                .enqueue(Dest::MODE, &format!("PONG {token}"), now);
        }
        "PONG" => {
            session.awaiting_pong = false;
            if let Some(ts) = params.get(1).and_then(|t| t.parse::<u64>().ok()) {
                let lag = session.started.elapsed().as_secs().saturating_sub(ts);
                session
                    .scheduler
                    .set_lag(u32::try_from(lag).unwrap_or(u32::MAX));
                events.deliver(Event::Lag(lag)).await;
            }
        }
        "001" => {
            session.registered = true;
            if let Some(accepted) = params.first() {
                session.nicks.accepted(accepted);
                events.deliver(Event::Nick(accepted.clone())).await;
            }
            // Usermode defaults (wraith `+iws`, configurable; an
            // empty string skips the MODE entirely).
            if let Some(me) = params.first().filter(|_| !session.usermodes.is_empty()) {
                let _ = session.scheduler.enqueue(
                    Dest::MODE,
                    &format!("MODE {} :{}", me, session.usermodes.clone()),
                    now,
                );
            }
        }
        "004" => {
            session.features.apply_004(&params);
            // Cache the raw negotiation for restart parity.
            let _ =
                session
                    .scheduler
                    .enqueue(Dest::CACHE, &format!("004 {}", params.join(" ")), now);
            if session.features.burst_aware() {
                // hybrid does not do flood-count accounting.
                let hybrid = session
                    .features
                    .version
                    .to_ascii_lowercase()
                    .contains("hybrid");
                session.scheduler.begin_connect_burst(now, !hybrid);
            }
        }
        "005" => {
            session.features.apply_005(&params);
            let _ =
                session
                    .scheduler
                    .enqueue(Dest::CACHE, &format!("005 {}", params.join(" ")), now);
            session.scheduler.set_penalties(session.features.penalty);
            if let Some(network) = session.features.network.clone() {
                session.scheduler.set_network(&network);
            }
            session.nicks.set_nicklen(session.features.nicklen);
            if session.features.monitor.is_some() {
                session.nicks.set_monitor(true);
                // MONITOR list rehash (wraith: MONITOR C, MONITOR + …).
                let watch = session.nicks.watch_list().join(",");
                if !watch.is_empty() {
                    let _ =
                        session
                            .scheduler
                            .enqueue(Dest::SERVER, &format!("MONITOR + {watch}"), now);
                }
            }
            if session.features.penalty {
                session.scheduler.set_penalties(true);
            }
            // NOTE: no announce here — 005 bursts span several lines
            // (Ergo sends NETWORK on the second), so the Registered
            // event fires at end-of-MOTD (376/422) with the complete
            // feature set.
            // DEAF/CALLERID self-management.
            if let (Some(deaf), true) = (session.features.deaf, deaf_wanted(session)) {
                if !session.in_deaf {
                    session.in_deaf = true;
                    let _ = session.scheduler.enqueue(
                        Dest::SERVER,
                        &format!("MODE {} +{deaf}", session.nicks.current()),
                        now,
                    );
                }
            }
            if let (Some(callerid), true) = (session.features.callerid, callerid_wanted(session)) {
                if !session.in_callerid {
                    session.in_callerid = true;
                    let _ = session.scheduler.enqueue(
                        Dest::SERVER,
                        &format!("MODE {} +{callerid}", session.nicks.current()),
                        now,
                    );
                }
            }
        }
        "433" | "432" | "437" => {
            let kind = NickError::from_numeric(&command).unwrap_or(NickError::InUse);
            // params: [current_nick_or_*, rejected_nick, :text]
            let rejected = params.get(1).cloned().unwrap_or_default();
            if !session.registered {
                if let Some(next) = session.nicks.collision(&rejected, kind) {
                    let _ = session
                        .scheduler
                        .enqueue(Dest::SERVER, &format!("NICK {next}"), now);
                }
            } else {
                // A regain attempt collided: back off (the debounce
                // gates the next attempt).
                session.nicks.collision(&rejected, kind);
            }
        }
        "303" => {
            // ISON reply: nicks currently in use (minus our own).
            let online: Vec<String> = params
                .first()
                .map(|list| list.split_ascii_whitespace().map(str::to_string).collect())
                .unwrap_or_default();
            if let Some(regain) = session.nicks.monitor_reply(&online) {
                let _ = session
                    .scheduler
                    .enqueue(Dest::MODE_NEXT, &format!("NICK {regain}"), now);
            }
        }
        "730" => {
            // MONONLINE: watched nicks came back online — the regain
            // machinery simply keeps waiting (no action).
        }
        "731" => {
            // MONOFFLINE: watched nicks dropped — regain when the
            // primary is among them.
            let offline = params.join(" ");
            let primary = session.nicks.primary().to_string();
            let primary_dropped = offline
                .split(',')
                .any(|n| n.trim().eq_ignore_ascii_case(&primary));
            if primary_dropped && session.nicks.regain_ready(now) {
                let _ = session
                    .scheduler
                    .enqueue(Dest::MODE_NEXT, &format!("NICK {primary}"), now);
            }
        }
        "354" => {
            if let Some(entry) = crate::who::parse_354(&params) {
                events.deliver(Event::Who(entry)).await;
            }
        }
        "315" => {
            // :server 315 <mynick> <channel> :End of WHO — the
            // channel is the SECOND param (the first is our nick).
            if let Some(channel) = params.get(1) {
                for line in session.who.end_of_who(channel) {
                    let _ = session.scheduler.enqueue(Dest::MODE, &line, now);
                }
                events.deliver(Event::WhoEnd(channel.clone())).await;
            }
        }
        "JOIN" => {
            // Our own join: enumerate the channel (WHOX chain).
            let channel = params.first().cloned().unwrap_or_default();
            if !channel.is_empty() && prefix_nick.eq_ignore_ascii_case(session.nicks.current()) {
                for line in session.who.request(&channel) {
                    let _ = session.scheduler.enqueue(Dest::MODE, &line, now);
                }
            }
        }
        "NICK" => {
            let new_nick = params.first().cloned().unwrap_or_default();
            if prefix_nick.eq_ignore_ascii_case(session.nicks.current()) {
                session.nicks.accepted(&new_nick);
                events.deliver(Event::NickForced(new_nick)).await;
            } else if session.nicks.regain_pending() {
                // Someone gave up a nick we want: poll it now (the
                // debounce decides whether we act).
                if session.features.monitor.is_none() {
                    let _ =
                        session
                            .scheduler
                            .enqueue(Dest::SERVER, &format!("ISON {new_nick}"), now);
                }
            }
        }
        "376" | "422" => {
            // End of MOTD (or MOTD missing): the registration burst
            // is complete even without 005.
            session.maybe_announce(events).await;
        }
        "465" => return LineOutcome::Fatal("klined".to_string()),
        "451" => return LineOutcome::Fatal("not registered".to_string()),
        "ERROR" => {
            return LineOutcome::Fatal(format!(
                "error: {}",
                params.first().cloned().unwrap_or_default()
            ))
        }
        _ => {}
    }
    events.deliver(Event::Line(message)).await;
    LineOutcome::Continue
}

impl Session {
    /// Announce registration once negotiation has had its chance
    /// (first 005 after 001; end-of-MOTD fallback).
    async fn maybe_announce(&mut self, events: &EventSink) {
        if self.registered && !self.announced {
            self.announced = true;
            events
                .deliver(Event::Registered(Box::new(self.features.clone())))
                .await;
        }
    }
}

fn deaf_wanted(session: &Session) -> bool {
    session.deaf_config
}

fn callerid_wanted(session: &Session) -> bool {
    session.callerid_config
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn client_config_defaults() {
        let cfg = ClientConfig::new("wraith", vec![]);
        assert_eq!(cfg.nick, "wraith");
        assert_eq!(cfg.usermodes, "+iws");
        assert!(cfg.use_deaf && cfg.use_callerid);
        assert_eq!(cfg.ping_interval, PING_INTERVAL);
        assert_eq!(cfg.stoned_timeout, STONED_TIMEOUT);
    }
}
