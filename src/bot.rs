//! Per-bot and hub runtime entry points.
//!
//! The hub runs the SSH listener, the tandem core actor, and the
//! state store: encrypted persistent state with backups, full sync
//! over the `egregore-sync@egregore` subsystem on link, and share
//! deltas with per-leaf replay journals. Leaf children connect with
//! user `handle/nick`, run the tandem leaf actor, assemble the full
//! sync into their in-memory replica, apply deltas, and report
//! readiness.

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use arc_swap::ArcSwap;
use egregore_botnet::codec::Frame;
use egregore_botnet::hub::{
    HubIdentity, HubOptions, HubTandemEvent, Link, LinkWriter, TandemHubSender,
};
use egregore_botnet::leaf::{LeafIdentity, LeafOptions, LeafSession, LeafTandemEvent};
use egregore_core::config::{HubConfig, LeafConfig};
use egregore_ssh::authorized_keys::AuthorizedKeys;
use egregore_ssh::client::{self, ClientError, LeafEvent};
use egregore_ssh::hostkey;
use egregore_ssh::server::{self, ChannelWriter};
use egregore_store::doc::{self, Flags, StateDocument, UserRecord};
use egregore_store::share::ShareDelta;
use egregore_store::sync::{frame_chunks, frame_end, ReplayJournal, SyncAssembler};
use egregore_store::{actor as state_actor, crypto as store_crypto, persist as store_persist};

use crate::launcher::wait_for_signal;

/// Tandem version stamp: (buildts, commit). Build tooling injects
/// `EGREGORE_BUILDTS`/`EGREGORE_COMMIT` (numeric buildts versions
/// drive update offers); local builds fall back to `0/dev`.
fn version_stamp() -> (u64, String) {
    let buildts = option_env!("EGREGORE_BUILDTS")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let commit = option_env!("EGREGORE_COMMIT").unwrap_or("dev");
    (buildts, commit.to_string())
}

// ---------------------------------------------------------------------
// Leaf side
// ---------------------------------------------------------------------

/// Single-bot child mode (`--bot <nick>`): validate the selection and
/// run the outbound SSH transport + tandem session until
/// SIGTERM/SIGINT.
pub async fn run_leaf_bot(cfg: LeafConfig, nick: &str) -> Result<(), Box<dyn Error>> {
    let Some(bot) = cfg.select_bot(nick) else {
        return Err(format!(
            "bot `{nick}` is not declared in this config (declared: {})",
            cfg.bots
                .iter()
                .map(|bot| bot.nick.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
        .into());
    };

    let leaf_key = load_leaf_identity(&cfg)?;
    let handle = resolve_handle(&cfg);
    // One SSH user per bot: sibling bots on one leaf connect as
    // distinct users and must not displace each other.
    let user = format!("{handle}/{nick}");

    let hubs: Vec<(String, u16, String)> = cfg
        .hubs
        .iter()
        .map(|hub| (hub.host.clone(), hub.port, hub.hostkey.clone()))
        .collect();

    let (buildts, commit) = version_stamp();
    let identity = LeafIdentity {
        nick: nick.to_string(),
        buildts,
        commit,
        fflags: 0,
    };

    // In-memory state replica: empty until the first full sync, then
    // swapped atomically and delta-maintained.
    let replica = Arc::new(ArcSwap::from_pointee(StateDocument::empty()));

    // Coordination bridge: engine frames flow to the hub, hub frames
    // flow to the IRC runtime (gi/mr/kl/df/rc).
    let (to_hub_tx, to_hub_rx) = tokio::sync::mpsc::channel::<Frame>(64);
    let (from_hub_tx, mut from_hub_rx) = tokio::sync::mpsc::channel::<CoordSignal>(64);
    let bridge = LeafBridge {
        to_hub: to_hub_rx,
        from_hub: from_hub_tx,
    };

    // Fleet updates (§14): the pinned release verifying key, when
    // configured — artifacts failing verification are discarded with
    // the running version untouched.
    let release_key = cfg
        .release_key
        .as_deref()
        .and_then(egregore_updates::artifact::ReleaseKey::from_hex);

    let obs = Arc::new(LeafObs::default());

    // Restart-storm guard (add-reliability-rules): degrade latch for
    // flapping hub links — actions suspend, IRC stays up.
    let storm = Arc::new(StormGuard::new());

    // Leaf-side traffic accounting for the IRC plane (the hub counts
    // botnet/console/transfer itself; IRC bytes only exist here). The
    // 60s lo snapshot forwards today/lifetime to the hub registry.
    let irc_traffic = Arc::new(egregore_observability::traffic::TrafficAccountant::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    ));

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let transport = tokio::spawn(leaf_transport_loop(
        hubs,
        user.clone(),
        identity,
        leaf_key,
        Arc::clone(&replica),
        shutdown_rx,
        bridge,
        release_key,
        Arc::clone(&obs),
        Arc::clone(&storm),
    ));

    // IRC runtime (add-irc-client): the bot's server pool (per-bot
    // override or the shared list), flood-safe scheduler, nick
    // management, health. The channel engine consumes every line;
    // coordination frames from the hub and a 10s tick (sweep, role
    // rebalance, cookie-key refresh) join the same loop.
    let mut pool = bot.servers.clone().unwrap_or_else(|| cfg.servers.clone());
    // Bot-level family preference (wraith `net.v6`): stamp entries
    // that don't carry an explicit family scheme.
    if let Some(prefer_v6) = bot.ipv6 {
        let forced = if prefer_v6 {
            egregore_core::config::Family::V6
        } else {
            egregore_core::config::Family::V4
        };
        for entry in pool.iter_mut() {
            if entry.family == egregore_core::config::Family::Any {
                entry.family = forced;
            }
        }
    }
    let mut irc_config = egregore_irc::client::ClientConfig::new(nick, pool);
    if let Some(ircname) = bot.ircname.clone() {
        irc_config.realname = ircname;
    }
    if let Some(spec) = bot.host.clone() {
        match resolve_vhost(&spec).await {
            Some(ip) => {
                eprintln!("egregore: irc `{nick}` vhost {ip} ({spec})");
                irc_config.vhost = Some(ip);
            }
            None => eprintln!(
                "egregore: irc `{nick}` WARNING: vhost `{spec}` does not \
                 resolve to an IP — connecting from the default source address"
            ),
        }
    }
    {
        let traffic = Arc::clone(&irc_traffic);
        irc_config.byte_hook = Some(Arc::new(move |bytes, is_tx| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let dir = if is_tx {
                egregore_observability::traffic::Dir::Tx
            } else {
                egregore_observability::traffic::Dir::Rx
            };
            traffic.record(
                egregore_observability::traffic::TrafficClass::Irc,
                dir,
                bytes,
                now,
            );
        }));
    }
    let mut irc = egregore_irc::client::IrcClient::spawn(irc_config);
    let irc_handle = irc.handle();
    let irc_logger = tokio::spawn({
        let nick = nick.to_string();
        let mut events = irc.take_events();
        let replica = Arc::clone(&replica);
        let mut engine = egregore_channels::engine::Engine::new(&nick);
        // Cloaking persona (add-ctcp-cloaking): adopted at start; a
        // `cloak-script` botset pin re-adopts on the tick once the
        // sync has landed.
        let mut cloak = egregore_irc::ctcp::Cloak::adopt(None, egregore_irc::ctcp::CloakRng::new());
        let to_hub = to_hub_tx.clone();
        let handle = irc_handle.clone();
        let obs = Arc::clone(&obs);
        let irc_traffic = Arc::clone(&irc_traffic);
        let storm = Arc::clone(&storm);
        let mut metric_tick: u32 = 0;
        let mut degrade_announced = false;
        async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await; // the first tick fires immediately
            loop {
                tokio::select! {
                    event = events.recv() => {
                        let Some(event) = event else { break };
                        report_irc_event(&nick, &event);
                        match &event {
                            egregore_irc::client::Event::Registered(features) => {
                                if let Some(network) = &features.network {
                                    engine.set_network(network);
                                }
                                // Channel joining moved to the engine
                                // tick: slowjoin joins the replica's
                                // channels one per tick with jitter
                                // (wraith `join_chans` + slowjoin).
                            }
                            egregore_irc::client::Event::Lag(secs) => {
                                engine.set_lag(u32::try_from(*secs).unwrap_or(u32::MAX));
                            }
                            egregore_irc::client::Event::Line(message) => {
                                // Our own prefix teaches us our
                                // userhost (get-in requests need it).
                                if let Some(egregore_irc::line::Prefix::Client {
                                    nick: seen,
                                    user: Some(user),
                                    host: Some(host),
                                }) = &message.prefix
                                {
                                    if seen.eq_ignore_ascii_case(&nick)
                                        && !user.is_empty()
                                        && !host.is_empty()
                                    {
                                        engine.set_my_userhost(&format!(
                                            "{seen}!{user}@{host}"
                                        ));
                                    }
                                }
                                // Direct CTCPs to our nick: the cloak
                                // answers in the persona's voice
                                // (flood-bounded, dronemon-prioritized).
                                if message.command == "PRIVMSG" {
                                    let target =
                                        message.params.first().cloned().unwrap_or_default();
                                    let body = message.trailing().unwrap_or_default();
                                    let sender_nick = match &message.prefix {
                                        Some(egregore_irc::line::Prefix::Client { nick: n, .. }) => {
                                            n.clone()
                                        }
                                        _ => String::new(),
                                    };
                                    if target.eq_ignore_ascii_case(&nick)
                                        && body.starts_with('\u{1}')
                                        && !sender_nick.is_empty()
                                    {
                                        if let Some((queue, line)) = cloak.as_mut().and_then(|cloak| {
                                            cloak.reply(&sender_nick, body, std::time::Instant::now())
                                        }) {
                                            let dest = match queue {
                                                egregore_irc::ctcp::ReplyQueue::Server => {
                                                    egregore_irc::scheduler::Dest::SERVER
                                                }
                                                egregore_irc::ctcp::ReplyQueue::Help => {
                                                    egregore_irc::scheduler::Dest::HELP
                                                }
                                            };
                                            eprintln!(
                                                "egregore: irc `{nick}` ctcp → {line}"
                                            );
                                            obs.ctcp_replies
                                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                            handle.send(egregore_irc::client::Command::Send(
                                                dest, line,
                                            ));
                                        }
                                    }
                                }
                                let doc = replica.load_full();
                                let actions =
                                    engine.on_irc_message(message, &doc, std::time::Instant::now());
                                for action in actions {
                                    count_leaf_stats(&obs, &action);
                                    apply_action(&nick, action, &handle, &to_hub, cloak.as_ref()).await;
                                }
                            }
                            // WHOX inventory feeds the engine's member
                            // map (pre-existing members included).
                            egregore_irc::client::Event::Who(entry) => {
                                engine.on_who_entry(&entry);
                            }
                            egregore_irc::client::Event::WhoEnd(channel) => {
                                engine.on_who_end(&channel);
                            }
                            _ => {}
                        }
                    }
                    signal = from_hub_rx.recv() => {
                        match signal {
                            Some(CoordSignal::NetBots(bots)) => engine.set_net_bots(bots),
                            Some(CoordSignal::Frame(frame)) => {
                                if let Some(input) = decode_coord_frame(&nick, &frame) {
                                    let doc = replica.load_full();
                                    let actions = engine.on_coordination(
                                        input,
                                        &doc,
                                        std::time::Instant::now(),
                                    );
                                    for action in actions {
                                        apply_action(&nick, action, &handle, &to_hub, cloak.as_ref()).await;
                                    }
                                } else if frame.code == "rc" {
                                    execute_rc(&nick, &frame, &handle, &to_hub, &engine, cloak.as_mut(), &obs).await;
                                } else if frame.code == "aw" {
                                    eprintln!(
                                        "egregore: irc `{nick}` NET ALARM: {}",
                                        frame.args.join(" ")
                                    );
                                } else {
                                    eprintln!(
                                        "egregore: irc `{nick}` tandem: {}",
                                        frame.render()
                                    );
                                }
                            }
                            None => {
                                // Transport between sessions; the next
                                // link re-announces the net.
                            }
                        }
                    }
                    _ = tick.tick() => {
                        metric_tick = metric_tick.wrapping_add(1);
                        if metric_tick % 6 == 0 {
                            // Leaf metric snapshot over lo (60s
                            // cadence): the hub registry exposes it
                            // on /metrics.
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let ts =
                                egregore_observability::lo::normalize(
                                    now,
                                    obs.current_offset(),
                                );
                            use std::sync::atomic::Ordering::Relaxed;
                            let mut series: Vec<(&str, String, u64)> = vec![
                                ("leaf_kicks_total", format!("bot={nick}"), obs.kicks.load(Relaxed)),
                                ("leaf_bans_total", format!("bot={nick}"), obs.bans.load(Relaxed)),
                                (
                                    "leaf_op_requests_total",
                                    format!("bot={nick}"),
                                    obs.op_requests.load(Relaxed),
                                ),
                                (
                                    "leaf_ctcp_replies_total",
                                    format!("bot={nick}"),
                                    obs.ctcp_replies.load(Relaxed),
                                ),
                                (
                                    "leaf_flood_punishments_total",
                                    format!("bot={nick}"),
                                    obs.flood_punishments.load(Relaxed),
                                ),
                                (
                                    "leaf_degraded",
                                    format!("bot={nick}"),
                                    u64::from(storm.degraded()),
                                ),
                                // Bounded-queue saturation (§14): IRC
                                // event backpressure hits and dropped
                                // advisory commands.
                                (
                                    "leaf_irc_event_backpressure_total",
                                    format!("bot={nick}"),
                                    handle.queue_saturation().0,
                                ),
                                (
                                    "leaf_irc_commands_dropped_total",
                                    format!("bot={nick}"),
                                    handle.queue_saturation().1,
                                ),
                            ];
                            // IRC traffic (today/lifetime split kept by
                            // the leaf accountant; the hub's debug
                            // surface merges it with its own rows).
                            for row in irc_traffic.snapshot() {
                                let (class, dir, today, lifetime) = row;
                                if class != egregore_observability::traffic::TrafficClass::Irc {
                                    continue;
                                }
                                for (scope, value) in [("today", today), ("lifetime", lifetime)] {
                                    series.push((
                                        "leaf_traffic_bytes",
                                        format!("bot={nick},class=irc,dir={},scope={scope}", dir.name()),
                                        value,
                                    ));
                                }
                            }
                            for (name, labels, value) in series {
                                let _ = to_hub
                                    .send(Frame::from_args(
                                        "lo",
                                        egregore_observability::lo::encode_lo(
                                            &nick,
                                            egregore_observability::classes::Class::Debug,
                                            ts,
                                            &format!("metric {name} {labels} {value}"),
                                        ),
                                    ))
                                    .await;
                            }
                        }
                        let doc = replica.load_full();
                        // Fleet channel ops (slowjoin/slowpart,
                        // +chan/-chan propagation): join missing
                        // channels one per tick (10s spacing) with a
                        // 25% deferral chance (the ±25% jitter),
                        // part channels whose policy vanished.
                        engine.retract_missing(&doc);
                        let defer = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.subsec_nanos() % 4 == 0)
                            .unwrap_or(false);
                        if !defer {
                            if let Some(channel) =
                                engine.join_missing(&doc).into_iter().next()
                            {
                                if channel.starts_with('#') {
                                    eprintln!(
                                        "egregore: irc `{nick}` slowjoin: {channel}"
                                    );
                                    handle.send(
                                        egregore_irc::client::Command::Send(
                                            egregore_irc::scheduler::Dest::SERVER,
                                            format!("JOIN {channel}"),
                                        ),
                                    );
                                }
                            }
                            if let Some(action) = engine.part_orphaned(&doc) {
                                apply_action(
                                    &nick,
                                    action,
                                    &handle,
                                    &to_hub,
                                    cloak.as_ref(),
                                )
                                .await;
                            }
                        }
                        // Cookie keys ride the shared state
                        // (`cookie-key` setting per channel).
                        for channel in doc.channels.values() {
                            if let Some(key) = channel.settings.get("cookie-key") {
                                engine.set_cookie_key(&channel.dname, key);
                            }
                        }
                        // Storm degrade (add-reliability-rules): the hub
                        // link is flapping, so the replica may be
                        // stale — keep IRC, suspend acting on it, and
                        // announce both edges once.
                        if storm.degraded() {
                            if !degrade_announced {
                                degrade_announced = true;
                                eprintln!(
                                    "egregore: irc `{nick}` NET ALARM: restart \
                                     storm — degraded mode (actions suspended, \
                                     IRC links kept)"
                                );
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                let _ = to_hub
                                    .send(Frame::from_args(
                                        "lo",
                                        egregore_observability::lo::encode_lo(
                                            &nick,
                                            egregore_observability::classes::Class::Warn,
                                            egregore_observability::lo::normalize(
                                                now,
                                                obs.current_offset(),
                                            ),
                                            "NET ALARM: restart storm — degraded mode \
                                             (actions suspended, IRC links kept)",
                                        ),
                                    ))
                                    .await;
                            }
                        } else if degrade_announced {
                            degrade_announced = false;
                            eprintln!(
                                "egregore: irc `{nick}` storm recovered — \
                                 actions resumed"
                            );
                        }
                        let actions = if storm.degraded() {
                            Vec::new()
                        } else {
                            engine.sweep(&doc, std::time::Instant::now())
                        };
                        for action in actions {
                            apply_action(&nick, action, &handle, &to_hub, cloak.as_ref()).await;
                        }
                        // Cloak housekeeping on the tick: the
                        // `cloak-script` botset pin re-adopts the
                        // persona once, and the minutely away cycle
                        // runs when enabled.
                        if let Some(pin) = doc
                            .botset
                            .get(&nick)
                            .and_then(|set| set.get("cloak-script"))
                            .and_then(|v| v.parse::<u32>().ok())
                        {
                            if cloak.as_ref().map(|c| c.persona_id()) != Some(pin) {
                                if let Some(adopted) = egregore_irc::ctcp::Cloak::adopt(
                                    Some(pin),
                                    egregore_irc::ctcp::CloakRng::new(),
                                ) {
                                    eprintln!(
                                        "egregore: irc `{nick}` cloak: persona {} pinned",
                                        adopted.persona_name()
                                    );
                                    cloak = Some(adopted);
                                }
                            }
                        }
                        let autoaway_on = doc
                            .botset
                            .get(&nick)
                            .and_then(|set| set.get("irc-autoaway"))
                            .map(|v| v != "0")
                            .unwrap_or(true);
                        if autoaway_on {
                            if let Some(cloak_mut) = cloak.as_mut() {
                                if let Some(line) =
                                    cloak_mut.away_tick(std::time::Instant::now())
                                {
                                    eprintln!("egregore: irc `{nick}` cloak: {line}");
                                    handle.send(egregore_irc::client::Command::Send(
                                        egregore_irc::scheduler::Dest::HELP,
                                        line,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    eprintln!(
        "egregore: leaf bot `{nick}` (user `{user}`) linking to the hub \
         list…"
    );
    wait_for_signal().await;
    eprintln!("egregore: leaf bot `{nick}` stopping");
    let _ = shutdown_tx.send(true);
    irc.stop().await;
    irc_logger.abort();
    let _ = transport.await;
    Ok(())
}

/// Engine dest names → scheduler destinations.
fn map_engine_dest(dest: &str) -> egregore_irc::scheduler::Dest {
    match dest {
        "MODE_NEXT" => egregore_irc::scheduler::Dest::MODE_NEXT,
        "SERVER" => egregore_irc::scheduler::Dest::SERVER,
        "MODE" => egregore_irc::scheduler::Dest::MODE,
        "HELP" => egregore_irc::scheduler::Dest::HELP,
        _ => egregore_irc::scheduler::Dest::SERVER,
    }
}

// ---------------------------------------------------------------------
// Coordination bridge (leaf side)
// ---------------------------------------------------------------------

/// Resolve a bot vhost spec to one local IP (wraith convention: a
/// leading `+` marks IPv6; brackets tolerated). IP literals parse
/// directly; hostnames resolve once here at startup.
async fn resolve_vhost(spec: &str) -> Option<std::net::IpAddr> {
    let trimmed = spec
        .trim_start_matches('+')
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Some(ip);
    }
    let resolved = tokio::net::lookup_host((trimmed, 0)).await.ok()?;
    resolved.into_iter().next().map(|addr| addr.ip())
}

/// Leaf-side observability cell: hub clock offset + counters that
/// ride the lo metric snapshots.
#[derive(Default)]
struct LeafObs {
    /// Hub-minus-local unix offset (ts beacon).
    offset: std::sync::Mutex<i64>,
    kicks: std::sync::atomic::AtomicU64,
    bans: std::sync::atomic::AtomicU64,
    op_requests: std::sync::atomic::AtomicU64,
    ctcp_replies: std::sync::atomic::AtomicU64,
    flood_punishments: std::sync::atomic::AtomicU64,
}

impl LeafObs {
    fn set_offset(&self, hub_now: u64) {
        let local = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut slot) = self.offset.lock() {
            *slot = egregore_observability::lo::clock_offset(hub_now, local);
        }
    }

    fn current_offset(&self) -> i64 {
        self.offset.lock().map(|slot| *slot).unwrap_or(0)
    }
}

/// Restart-storm guard (add-reliability-rules): tracks tandem session
/// restarts; N within M trips a controlled global degrade — keep the
/// IRC connections, suspend acting on possibly-stale state, alarm —
/// and never exits the process. A session that stayed up at least
/// `STORM_HEALTHY` clears both the window and the degrade.
struct StormGuard {
    degraded: std::sync::atomic::AtomicBool,
    restarts: std::sync::Mutex<std::collections::VecDeque<std::time::Instant>>,
}

/// Storm threshold: session restarts within the window.
const STORM_N: usize = 5;
/// Storm window.
const STORM_WINDOW: std::time::Duration = std::time::Duration::from_secs(120);
/// A session this long counts as healthy (resets the window).
const STORM_HEALTHY: std::time::Duration = std::time::Duration::from_secs(60);

impl StormGuard {
    fn new() -> Self {
        StormGuard {
            degraded: std::sync::atomic::AtomicBool::new(false),
            restarts: std::sync::Mutex::new(std::collections::VecDeque::new()),
        }
    }

    /// Record one session restart; true when this trip newly entered
    /// degraded mode (the caller raises the alarm).
    fn record_restart(&self) -> bool {
        if let Ok(mut restarts) = self.restarts.lock() {
            restarts.push_back(std::time::Instant::now());
            while let Some(oldest) = restarts.front() {
                if oldest.elapsed() >= STORM_WINDOW {
                    restarts.pop_front();
                } else {
                    break;
                }
            }
            if restarts.len() >= STORM_N {
                return !self
                    .degraded
                    .swap(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        false
    }

    /// A healthy-length session ended: reset the window and lift the
    /// degrade (returns true when a degrade was lifted).
    fn note_healthy(&self) -> bool {
        if let Ok(mut restarts) = self.restarts.lock() {
            restarts.clear();
        }
        self.degraded
            .swap(false, std::sync::atomic::Ordering::Relaxed)
    }

    fn degraded(&self) -> bool {
        self.degraded.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Hub → engine signals on the coordination bridge.
enum CoordSignal {
    /// The linked net (re)formed; empty = single-bot fallback.
    NetBots(Vec<String>),
    /// A tandem frame for the engine/driver (gi/mr/kl/aw/rc).
    Frame(Frame),
}

/// The leaf-side coordination bridge: engine-produced frames flow to
/// the hub, hub frames flow to the IRC runtime.
struct LeafBridge {
    to_hub: tokio::sync::mpsc::Receiver<Frame>,
    from_hub: tokio::sync::mpsc::Sender<CoordSignal>,
}

/// Engine → tandem frame. `gi` subcodes carry the requesting nick so
/// responders can target their op at the requester.
fn encode_coord_event(
    my_nick: &str,
    event: &egregore_channels::coordination::CoordEvent,
) -> Option<Frame> {
    use egregore_channels::coordination::CoordEvent;
    Some(match event {
        CoordEvent::OpRequest { channel, view } => Frame::from_args(
            "gi",
            vec![
                "o".to_string(),
                my_nick.to_string(),
                channel.clone(),
                view.network.clone(),
                view.members.to_string(),
                view.probe.clone(),
            ],
        ),
        CoordEvent::GetIn { channel, userhost } => Frame::from_args(
            "gi",
            vec![
                "i".to_string(),
                my_nick.to_string(),
                channel.clone(),
                userhost.clone(),
            ],
        ),
        CoordEvent::KeyRelay { channel, key } => Frame::from_args(
            "gi",
            vec![
                "K".to_string(),
                my_nick.to_string(),
                channel.clone(),
                key.clone(),
            ],
        ),
        CoordEvent::MrShare { to, channel, line } => {
            // `MODE <chan> <flags> <targets>` → mr <to> <chan> <flags>
            // <targets…> (skip the MODE verb and the channel).
            let mut args = vec!["m".to_string(), to.clone(), channel.clone()];
            args.extend(line.split_ascii_whitespace().skip(2).map(str::to_string));
            Frame::from_args("mr", args)
        }
        CoordEvent::Killed { nick } => Frame::from_args("kl", vec![nick.clone()]),
        CoordEvent::Deflag { channel, policy } => {
            Frame::from_args("df", vec![channel.clone(), policy.clone()])
        }
    })
}

/// Tandem frame → engine input. Only coordination-family frames
/// decode; everything else is None.
fn decode_coord_frame(
    my_nick: &str,
    frame: &Frame,
) -> Option<egregore_channels::coordination::CoordInput> {
    use egregore_channels::coordination::{ChannelView, CoordInput};
    match frame.code.as_str() {
        // gi o <from> <chan> <net> <members> <probe>
        "gi" => match frame.arg(0) {
            Some("o") => {
                let (Some(from), Some(channel), Some(network), Some(members), Some(probe)) = (
                    frame.arg(1),
                    frame.arg(2),
                    frame.arg(3),
                    frame.arg(4),
                    frame.arg(5),
                ) else {
                    return None;
                };
                if from.eq_ignore_ascii_case(my_nick) {
                    return None; // our own request echoed back
                }
                Some(CoordInput::GiO {
                    from: from.to_string(),
                    channel: channel.to_string(),
                    view: ChannelView {
                        network: network.to_string(),
                        members: members.parse::<u32>().unwrap_or(0),
                        probe: probe.to_string(),
                    },
                })
            }
            // gi i <from> <chan> <userhost>
            Some("i") => {
                let (Some(from), Some(channel), Some(userhost)) =
                    (frame.arg(1), frame.arg(2), frame.arg(3))
                else {
                    return None;
                };
                if from.eq_ignore_ascii_case(my_nick) {
                    return None;
                }
                Some(CoordInput::GiI {
                    from: from.to_string(),
                    channel: channel.to_string(),
                    userhost: userhost.to_string(),
                })
            }
            // gi K <from> <chan> <key>
            Some("K") => {
                let (Some(from), Some(channel), Some(key)) =
                    (frame.arg(1), frame.arg(2), frame.arg(3))
                else {
                    return None;
                };
                Some(CoordInput::GiK {
                    from: from.to_string(),
                    channel: channel.to_string(),
                    key: key.to_string(),
                })
            }
            _ => None,
        },
        // mr m <to> <chan> <modestring> <targets…>
        "mr" => {
            let (Some(to), Some(channel)) = (frame.arg(1), frame.arg(2)) else {
                return None;
            };
            if !to.eq_ignore_ascii_case(my_nick) {
                return None;
            }
            let rest: Vec<&str> = frame.args.iter().skip(3).map(String::as_str).collect();
            if rest.is_empty() {
                return None;
            }
            Some(CoordInput::MrShare {
                line: format!("MODE {channel} {}", rest.join(" ")),
            })
        }
        // kl ! <dead> — the escalation announcement.
        "kl" => {
            if frame.arg(0) == Some("!") {
                Some(CoordInput::KlEscalated {
                    dead: frame
                        .arg(1)
                        .and_then(|n| n.parse::<u32>().ok())
                        .unwrap_or(0),
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// A parsed fleet command from an `rc` frame (pure for tests).
#[derive(Debug, Clone, PartialEq, Eq)]
enum RcCommand {
    Jump(String),
    Release(String),
    Who(String),
    Status,
    Say(String),
    Away(String),
    Back,
    Rollback,
    /// Cycle a channel (PART+JOIN through the pacer). No argument =
    /// every managed channel.
    Cycle(String),
    /// Fleet down coordination: part every managed channel (the IRC
    /// link stays; silent-rejoin parity when reversed with `back`).
    Down,
    /// Traceroute: reply `td` with a timesync-normalized stamp so the
    /// hub reports per-hop timing.
    Trace,
    Unknown(String),
}

/// Parse the command text of an `rc` frame.
fn parse_rc(text: &str) -> RcCommand {
    let mut words = text.split_ascii_whitespace();
    let head = words.next().unwrap_or_default();
    let rest: Vec<&str> = words.collect();
    match head {
        "jump" | "server" => match rest.first() {
            Some(server) => RcCommand::Jump((*server).to_string()),
            None => RcCommand::Unknown("jump needs a server".to_string()),
        },
        "release" | "rn" => RcCommand::Release(
            rest.first()
                .map(|nick| (*nick).to_string())
                .unwrap_or_default(),
        ),
        "who" => match rest.first() {
            Some(channel) => RcCommand::Who((*channel).to_string()),
            None => RcCommand::Unknown("who needs a channel".to_string()),
        },
        "status" => RcCommand::Status,
        "away" => RcCommand::Away(rest.join(" ")),
        "back" => RcCommand::Back,
        "rollback" => RcCommand::Rollback,
        "cycle" => RcCommand::Cycle(rest.first().map(|c| (*c).to_string()).unwrap_or_default()),
        "down" => RcCommand::Down,
        "trace" | "t" => RcCommand::Trace,
        "say" => RcCommand::Say(rest.join(" ")),
        other if !other.is_empty() => RcCommand::Unknown(other.to_string()),
        _ => RcCommand::Unknown(String::new()),
    }
}

/// Count enforcement actions for the leaf metric snapshot.
fn count_leaf_stats(obs: &LeafObs, action: &egregore_channels::engine::Action) {
    use egregore_channels::engine::Action;
    use std::sync::atomic::Ordering::Relaxed;
    match action {
        Action::Send { line, .. } => {
            if line.starts_with("KICK ") {
                obs.kicks.fetch_add(1, Relaxed);
            } else if line.starts_with("MODE ") && line.contains(" +b ") {
                obs.bans.fetch_add(1, Relaxed);
            }
        }
        Action::Log(text) => {
            if text.contains("flood") || text.contains("lockdown") {
                obs.flood_punishments.fetch_add(1, Relaxed);
            }
        }
        Action::Coord(event)
            if matches!(
                event,
                egregore_channels::coordination::CoordEvent::OpRequest { .. }
            ) =>
        {
            obs.op_requests.fetch_add(1, Relaxed);
        }
        _ => {}
    }
}

/// Apply one engine action: queue the line, log, or translate a
/// coordination event onto the tandem bridge.
async fn apply_action(
    nick: &str,
    action: egregore_channels::engine::Action,
    irc_handle: &egregore_irc::client::ClientHandle,
    to_hub: &tokio::sync::mpsc::Sender<Frame>,
    cloak: Option<&egregore_irc::ctcp::Cloak>,
) {
    match action {
        egregore_channels::engine::Action::Send { dest, line } => {
            // Persona prefixes dress enforcement kicks
            // (kickprefix/bankickprefix parity).
            let line = match cloak {
                Some(cloak) => cloak.dress_kick(&line),
                None => line,
            };
            eprintln!("egregore: irc `{nick}` engine[{dest}]: {line}");
            irc_handle.send(egregore_irc::client::Command::Send(
                map_engine_dest(dest),
                line,
            ));
        }
        egregore_channels::engine::Action::Log(text) => {
            eprintln!("egregore: irc `{nick}` engine: {text}");
        }
        egregore_channels::engine::Action::Coord(event) => {
            if let Some(frame) = encode_coord_event(nick, &event) {
                eprintln!("egregore: irc `{nick}` coord → {}", frame.render());
                let _ = to_hub.send(frame).await;
            }
        }
        egregore_channels::engine::Action::Rbl {
            channel,
            nick: joined,
            host,
            zones,
            minutes,
        } => {
            // Off the hot path: the reverse-IP walk blocks on DNS.
            let handle = irc_handle.clone();
            tokio::spawn(async move {
                rbl_check(&channel, &joined, &host, zones, minutes, &handle).await;
            });
        }
    }
}

/// RBL lookup on join (add-channel-engine): reverse-IP walk over the
/// configured zones; any A record answers "listed" → timed ban +
/// kick. Unknown/failed lookups are silent no-ops (a broken DNS
/// path must never punish users).
async fn rbl_check(
    channel: &str,
    nick: &str,
    host: &str,
    zones: Vec<String>,
    minutes: u32,
    irc: &egregore_irc::client::ClientHandle,
) {
    let trimmed = host
        .trim_start_matches(['(', '['])
        .trim_end_matches([')', ']']);
    let Ok(ip) = trimmed.parse::<std::net::Ipv4Addr>() else {
        return; // cloaked/vhost names are not RBL-checkable here
    };
    let [a, b, c, d] = ip.octets();
    let reversed = format!("{d}.{c}.{b}.{a}");
    let queries: Vec<String> = zones
        .iter()
        .map(|zone| format!("{reversed}.{zone}:53"))
        .collect();
    let listed = tokio::task::spawn_blocking(move || {
        use std::net::ToSocketAddrs;
        for query in queries {
            if query
                .to_socket_addrs()
                .map(|mut addrs| addrs.next().is_some())
                .unwrap_or(false)
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    if !listed {
        return;
    }
    eprintln!("egregore: RBL: {nick} ({ip}) listed — banning for {minutes}m ({channel})");
    irc.send(egregore_irc::client::Command::Send(
        egregore_irc::scheduler::Dest::MODE_NEXT,
        format!("MODE {channel} +b *!*@{ip}"),
    ));
    irc.send(egregore_irc::client::Command::Send(
        egregore_irc::scheduler::Dest::MODE_NEXT,
        format!("KICK {channel} {nick} :RBL listed"),
    ));
    // Timed unban (minutes): the scheduler paces the line.
    let irc = irc.clone();
    let channel = channel.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(
            u64::from(minutes).saturating_mul(60),
        ))
        .await;
        irc.send(egregore_irc::client::Command::Send(
            egregore_irc::scheduler::Dest::MODE_NEXT,
            format!("MODE {channel} -b *!*@{ip}"),
        ));
    });
}

/// Execute an `rc` fleet-command frame addressed to us
/// (`rc <origin> cmd@<bot> <text…>`); replies ride the `c` partyline
/// relay back to the web console.
async fn execute_rc(
    nick: &str,
    frame: &Frame,
    irc_handle: &egregore_irc::client::ClientHandle,
    to_hub: &tokio::sync::mpsc::Sender<Frame>,
    engine: &egregore_channels::engine::Engine,
    cloak: Option<&mut egregore_irc::ctcp::Cloak>,
    obs: &LeafObs,
) {
    let origin = frame.arg(0).unwrap_or("hub").to_string();
    let target = frame.arg(1).unwrap_or_default();
    let Some(bot) = target.strip_prefix("cmd@") else {
        return;
    };
    if !bot.eq_ignore_ascii_case(nick) {
        return;
    }
    let text = frame
        .args
        .iter()
        .skip(2)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    let reply = |text: String| Frame::from_args("c", vec![format!("rc[{origin}]: {text}")]);
    match parse_rc(&text) {
        RcCommand::Jump(server) => {
            eprintln!("egregore: irc `{nick}` rc jump {server} (from {origin})");
            irc_handle.send(egregore_irc::client::Command::Jump(server.clone()));
            let _ = to_hub
                .send(reply(format!("{nick}: jumping to {server}")))
                .await;
        }
        RcCommand::Release(held) => {
            let nick_arg = if held.is_empty() {
                nick.to_string()
            } else {
                held
            };
            eprintln!("egregore: irc `{nick}` rc release {nick_arg} (from {origin})");
            irc_handle.send(egregore_irc::client::Command::Release(nick_arg.clone()));
            let _ = to_hub
                .send(reply(format!("{nick}: releasing {nick_arg}")))
                .await;
        }
        RcCommand::Who(channel) => {
            eprintln!("egregore: irc `{nick}` rc who {channel} (from {origin})");
            irc_handle.send(egregore_irc::client::Command::Who(channel.clone()));
            let _ = to_hub
                .send(reply(format!("{nick}: WHO {channel} queued")))
                .await;
        }
        RcCommand::Status => {
            let _ = to_hub
                .send(reply(format!("{nick}: {}", engine.status_line())))
                .await;
        }
        RcCommand::Say(text) if !text.is_empty() => {
            let _ = to_hub.send(reply(text)).await;
        }
        RcCommand::Say(_) => {
            let _ = to_hub.send(reply(format!("{nick}: say needs text"))).await;
        }
        RcCommand::Away(message) => {
            // Console-idle auto-away (dcc-autoaway bridge): away in
            // the persona's voice.
            let line = match cloak {
                Some(cloak) => {
                    if message.is_empty() {
                        cloak.set_console_away()
                    } else {
                        format!("AWAY :{message}")
                    }
                }
                None => format!("AWAY :{message}"),
            };
            eprintln!("egregore: irc `{nick}` rc away (from {origin})");
            irc_handle.send(egregore_irc::client::Command::Send(
                egregore_irc::scheduler::Dest::HELP,
                line.clone(),
            ));
            let _ = to_hub.send(reply(format!("{nick}: away set"))).await;
        }
        RcCommand::Rollback => {
            // Fleet rollback (§14): restore the retained previous
            // binary and restart into it.
            let _ = to_hub.send(reply(format!("{nick}: rolling back"))).await;
            match egregore_updates::install::current_exe() {
                Ok(exe) => match egregore_updates::install::rollback(&exe) {
                    Ok(()) => {
                        eprintln!("egregore: irc `{nick}` rc rollback — restarting");
                        let _ = to_hub
                            .send(reply(format!("{nick}: rollback done, restarting")))
                            .await;
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        if let Err(err) = egregore_updates::install::re_exec() {
                            eprintln!("egregore: rollback re-exec failed: {err}");
                        }
                    }
                    Err(err) => {
                        let _ = to_hub
                            .send(reply(format!("{nick}: rollback failed — {err}")))
                            .await;
                    }
                },
                Err(err) => {
                    let _ = to_hub
                        .send(reply(format!("{nick}: cannot locate executable — {err}")))
                        .await;
                }
            }
        }
        RcCommand::Back => {
            let line = match cloak {
                Some(cloak) => cloak.clear_console_away(),
                None => "AWAY :".to_string(),
            };
            eprintln!("egregore: irc `{nick}` rc back (from {origin})");
            irc_handle.send(egregore_irc::client::Command::Send(
                egregore_irc::scheduler::Dest::HELP,
                line,
            ));
            let _ = to_hub.send(reply(format!("{nick}: back"))).await;
        }
        RcCommand::Cycle(channel) => {
            // Fleet cycle coordination: PART+JOIN one channel (or all
            // managed) through the scheduler's pacer.
            let targets: Vec<String> = if channel.is_empty() {
                engine.channel_names()
            } else {
                vec![channel]
            };
            eprintln!(
                "egregore: irc `{nick}` rc cycle {} (from {origin})",
                targets.join(",")
            );
            for target in targets {
                irc_handle.send(egregore_irc::client::Command::Send(
                    egregore_irc::scheduler::Dest::MODE_NEXT,
                    format!("PART {target} :cycling"),
                ));
                irc_handle.send(egregore_irc::client::Command::Send(
                    egregore_irc::scheduler::Dest::SERVER,
                    format!("JOIN {target}"),
                ));
            }
            let _ = to_hub.send(reply(format!("{nick}: cycling"))).await;
        }
        RcCommand::Down => {
            // Fleet down coordination: part every managed channel —
            // the IRC link stays up (silent-rejoin parity: `cycle`
            // and the slowjoin tick bring them back).
            let targets = engine.channel_names();
            eprintln!(
                "egregore: irc `{nick}` rc down — parting {} channel(s) (from {origin})",
                targets.len()
            );
            for target in targets {
                irc_handle.send(egregore_irc::client::Command::Send(
                    egregore_irc::scheduler::Dest::MODE_NEXT,
                    format!("PART {target} :down"),
                ));
            }
            let _ = to_hub.send(reply(format!("{nick}: down"))).await;
        }
        RcCommand::Trace => {
            // Traceroute reply (t/td runtime): stamp with the
            // timesync-normalized clock so the hub reports per-hop
            // timing; multi-hop chains relay via the td broadcast.
            let local = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            // Timesync-normalized (the hub clock is the reference).
            let stamp_ms = {
                let local_ms = i128::from(u64::try_from(local).unwrap_or(0));
                let offset_ms = i128::from(obs.current_offset()).saturating_mul(1000);
                let normalized = local_ms.checked_add(offset_ms).unwrap_or(local_ms);
                u64::try_from(normalized.clamp(0, i128::from(u64::MAX))).unwrap_or(0)
            };
            let _ = to_hub
                .send(Frame::from_args(
                    "td",
                    vec![origin.clone(), format!("{nick}@{stamp_ms}")],
                ))
                .await;
        }
        RcCommand::Unknown(what) => {
            let _ = to_hub
                .send(reply(format!("{nick}: unknown rc command `{what}`")))
                .await;
        }
    }
}

/// IRC client event diagnostics (the channel engine will take over
/// the interesting ones).
fn report_irc_event(nick: &str, event: &egregore_irc::client::Event) {
    use egregore_irc::client::Event;
    match event {
        Event::Registered(features) => eprintln!(
            "egregore: irc `{nick}` registered on {} ({}) [MODES={} NICKLEN={} casemap={:?}]",
            features.network.as_deref().unwrap_or("unknown net"),
            features.server_name,
            features.modes,
            features.nicklen,
            features.casemap
        ),
        Event::Nick(accepted) => eprintln!("egregore: irc `{nick}` nick accepted: {accepted}"),
        Event::NickForced(new) => eprintln!("egregore: irc `{nick}` nick forced to {new}"),
        Event::Disconnected(reason) => eprintln!("egregore: irc `{nick}` disconnected: {reason}"),
        Event::Rotating(where_to) => eprintln!("egregore: irc `{nick}` rotating: {where_to}"),
        Event::Lag(secs) => eprintln!("egregore: irc `{nick}` lag {secs}s"),
        Event::Who(entry) => eprintln!(
            "egregore: irc `{nick}` who {}/{} = {}!{}@{} ({})",
            entry.channel,
            entry.nick,
            entry.nick,
            entry.user,
            entry.host,
            entry.ip.as_deref().unwrap_or("no ip")
        ),
        Event::WhoEnd(channel) => eprintln!("egregore: irc `{nick}` who end {channel}"),
        Event::Line(_) => {}
    }
}

/// Connect — run one tandem session per connection — fail over with
/// backoff. Owns the reconnect loop; the tandem actor ends the
/// session on stream loss (`Unlinked`).
async fn leaf_transport_loop(
    hubs: Vec<(String, u16, String)>,
    user: String,
    identity: LeafIdentity,
    leaf_key: egregore_ssh::russh::keys::PrivateKey,
    replica: Arc<ArcSwap<StateDocument>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    mut bridge: LeafBridge,
    release_key: Option<egregore_updates::artifact::ReleaseKey>,
    obs: Arc<LeafObs>,
    storm: Arc<StormGuard>,
) {
    if hubs.is_empty() {
        report_leaf_event(&LeafEvent::ConnectFailed {
            hub: "<no hubs configured>".to_string(),
            detail: "leaf config has an empty hub list".to_string(),
        });
        return;
    }
    let mut backoff = client::FailoverBackoff::default();
    let mut hub_index: usize = 0;
    loop {
        if *shutdown.borrow() {
            break;
        }
        let slot = hub_index.checked_rem(hubs.len()).unwrap_or(0);
        hub_index = hub_index.saturating_add(1);
        let Some((host, port, pin)) = hubs.get(slot) else {
            break;
        };
        let (host, port, pin) = (host.clone(), *port, pin.clone());
        match client::connect_hub(&host, port, &pin, &user, client::clone_key(&leaf_key)).await {
            Ok(mut connection) => {
                backoff.reset();
                let hub_name = connection.hub.clone();
                report_leaf_event(&LeafEvent::Connected {
                    hub: hub_name.clone(),
                    subsystems: vec![
                        server::SUBSYSTEM_TANDEM.to_string(),
                        server::SUBSYSTEM_SYNC.to_string(),
                        server::SUBSYSTEM_UPDATE.to_string(),
                    ],
                });
                let sync_channel = connection.take_sync();
                let update_channel = connection.take_update();
                match connection.take_tandem() {
                    Some(channel) => {
                        let session_start = std::time::Instant::now();
                        drive_tandem_session(
                            channel,
                            sync_channel,
                            update_channel,
                            &connection,
                            identity.clone(),
                            Arc::clone(&replica),
                            &mut shutdown,
                            &mut bridge,
                            release_key.clone(),
                            Arc::clone(&obs),
                        )
                        .await;
                        // Storm accounting: a healthy-length session
                        // resets the window (and lifts a degrade); a
                        // short one counts toward the storm.
                        if session_start.elapsed() >= STORM_HEALTHY {
                            if storm.note_healthy() {
                                eprintln!(
                                    "egregore: leaf `{user}`: storm recovered \
                                     (stable session)"
                                );
                            }
                        } else if storm.record_restart() {
                            eprintln!(
                                "egregore: leaf `{user}`: NET ALARM: restart \
                                 storm — degraded mode (actions suspended, \
                                 IRC links kept)"
                            );
                        }
                    }
                    None => {
                        report_leaf_event(&LeafEvent::Disconnected {
                            hub: hub_name,
                            detail: "tandem channel missing".to_string(),
                        });
                    }
                }
            }
            Err(err) => report_connect_error(&err),
        }
        // Backoff before the next attempt (skipped on shutdown).
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff.next_delay()) => {}
            _ = shutdown.changed() => {}
        }
    }
}

/// Run one tandem session: pump leaf-actor events to the runtime,
/// assemble the full sync into the replica, apply deltas, keep the
/// SSH session alive, return when the session ends. Coordination
/// frames cross the LeafBridge in both directions; the linked-net
/// roster (n/un/Linked) is tracked here and pushed to the engine.
async fn drive_tandem_session(
    tandem: egregore_ssh::russh::Channel<egregore_ssh::russh::client::Msg>,
    sync_channel: Option<egregore_ssh::russh::Channel<egregore_ssh::russh::client::Msg>>,
    update_channel: Option<egregore_ssh::russh::Channel<egregore_ssh::russh::client::Msg>>,
    connection: &client::HubConnection,
    identity: LeafIdentity,
    replica: Arc<ArcSwap<StateDocument>>,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    bridge: &mut LeafBridge,
    release_key: Option<egregore_updates::artifact::ReleaseKey>,
    obs: Arc<LeafObs>,
) {
    let my_nick = identity.nick.clone();
    let mut session =
        egregore_botnet::leaf::run_leaf(tandem.into_stream(), identity, LeafOptions::default())
            .await;
    let hub_name = connection.hub.clone();

    // Sync reader: raw bytes from the sync subsystem stream.
    let (sync_tx, mut sync_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let sync_reader = tokio::spawn(async move {
        if let Some(sync) = sync_channel {
            use tokio::io::AsyncReadExt;
            let mut stream = sync.into_stream();
            let mut chunk = [0u8; 4096];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let bytes = chunk.get(..n).unwrap_or(&[]).to_vec();
                        if sync_tx.send(bytes).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    // Fleet-update stream reader: raw bytes from the update
    // subsystem, assembled into one framed transfer.
    let (update_tx, mut update_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    let update_reader = tokio::spawn(async move {
        if let Some(update) = update_channel {
            use tokio::io::AsyncReadExt;
            let mut stream = update.into_stream();
            let mut chunk = [0u8; 8192];
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let bytes = chunk.get(..n).unwrap_or(&[]).to_vec();
                        if update_tx.send(bytes).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    let mut update_assembler = egregore_updates::wire::UpdateAssembler::new();
    let mut assembler = SyncAssembler::new();
    // Full-sync completion is two signals arriving in any order: the
    // in-stream sentinel (all sync bytes delivered — per-channel
    // ordering is guaranteed) and the tandem `s !` marker (the hub
    // is done offering this sync). Swap only when both have arrived.
    let mut sync_sentinel_seen = false;
    let mut sync_marker_seen = false;
    // The linked-net roster as this leaf sees it.
    let mut net: Vec<String> = Vec::new();
    let announce_net = |net: &[String], from_hub: &tokio::sync::mpsc::Sender<CoordSignal>| {
        let bots = net.to_vec();
        from_hub.try_send(CoordSignal::NetBots(bots))
    };
    let _ = announce_net(std::slice::from_ref(&my_nick), &bridge.from_hub);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                session.stop().await;
                connection.disconnect("leaf stopping").await;
                sync_reader.abort();
                update_reader.abort();
                return;
            }
            _ = tokio::time::sleep(server::KEEPALIVE_INTERVAL) => {
                if !connection.is_alive() {
                    report_leaf_event(&LeafEvent::Disconnected {
                        hub: hub_name.clone(),
                        detail: "session closed".to_string(),
                    });
                    break;
                }
                if let Err(err) = connection.keepalive().await {
                    report_leaf_event(&LeafEvent::Disconnected {
                        hub: hub_name.clone(),
                        detail: err.to_string(),
                    });
                    break;
                }
            }
            frame = bridge.to_hub.recv() => {
                if let Some(frame) = frame {
                    let _ = session.outbound.send(frame).await;
                }
            }
            bytes = update_rx.recv() => {
                if let Some(bytes) = bytes {
                    match update_assembler.feed(&bytes) {
                        Ok(true) => {
                            if let Some((sig, artifact)) = update_assembler.take() {
                                handle_fleet_update(
                                    &session, &release_key, &sig, &artifact,
                                )
                                .await;
                                // A successful install re-execs; a
                                // rejection keeps this session alive.
                            }
                        }
                        Ok(false) => {}
                        Err(err) => {
                            eprintln!(
                                "egregore: hub `{hub_name}` update stream \
                                 desynced: {err} (transfer aborted, \
                                 session kept)"
                            );
                        }
                    }
                }
            }
            bytes = sync_rx.recv() => {
                if let Some(bytes) = bytes {
                    if let Err(err) = assembler.feed(&bytes) {
                        eprintln!(
                            "egregore: hub `{hub_name}` sync stream \
                             desynced: {err} (waiting for the next full sync)"
                        );
                    }
                    if assembler.is_complete() {
                        sync_sentinel_seen = true;
                    }
                }
                // None: sync channel closed; the tandem session may
                // still be alive — deltas keep flowing.
            }
            event = session.next_event() => {
                match event {
                    Some(event) => {
                        if matches!(
                            &event,
                            LeafTandemEvent::Frame(frame)
                                if frame.code == "s" && frame.arg(0) == Some("!")
                        ) {
                            sync_marker_seen = true;
                        }
                        // Net roster + coordination routing.
                        match &event {
                            LeafTandemEvent::Linked {
                                known_bots, ..
                            } => {
                                // The roster holds IRC bots only — the
                                // hub itself does not sit on IRC and
                                // must not take a role slot.
                                net.clear();
                                net.push(my_nick.clone());
                                for bot in known_bots {
                                    if !net.iter().any(|n| n.eq_ignore_ascii_case(bot)) {
                                        net.push(bot.clone());
                                    }
                                }
                                let _ = announce_net(&net, &bridge.from_hub);
                            }
                            LeafTandemEvent::Frame(frame) => match frame.code.as_str() {
                                "n" => {
                                    if let Some((nick, _via)) = frame.as_new_bot() {
                                        if !nick.eq_ignore_ascii_case(&my_nick)
                                            && !net.iter().any(|n| n.eq_ignore_ascii_case(&nick))
                                        {
                                            net.push(nick);
                                            let _ = announce_net(&net, &bridge.from_hub);
                                        }
                                    }
                                }
                                "un" => {
                                    if let Some(nick) = frame.args.first() {
                                        net.retain(|n| !n.eq_ignore_ascii_case(nick));
                                        let _ = announce_net(&net, &bridge.from_hub);
                                    }
                                }
                                "ts" => {
                                    if let Some(hub_now) =
                                        egregore_observability::lo::decode_ts(&frame.args)
                                    {
                                        obs.set_offset(hub_now);
                                    }
                                }
                                "gi" | "mr" | "kl" | "aw" | "rc" => {
                                    let _ = bridge
                                        .from_hub
                                        .try_send(CoordSignal::Frame((**frame).clone()));
                                }
                                _ => {}
                            },
                            LeafTandemEvent::Unlinked { .. } => {
                                let _ = announce_net(&[], &bridge.from_hub);
                            }
                            _ => {}
                        }
                        handle_leaf_tandem_event(
                            &hub_name, &session, &replica, &mut assembler, &event,
                        ).await;
                        if sync_marker_seen
                            && sync_sentinel_seen
                            && !matches!(event, LeafTandemEvent::Unlinked { .. })
                        {
                            complete_full_sync(
                                &hub_name, &session, &replica, &mut assembler,
                            ).await;
                            sync_marker_seen = false;
                            sync_sentinel_seen = false;
                        }
                        if matches!(event, LeafTandemEvent::Unlinked { .. }) {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    session.stop().await;
    sync_reader.abort();
    update_reader.abort();
}

/// One complete framed transfer arrived: verify against the pinned
/// release key, atomically install, report, and re-exec. Any failure
/// leaves the running version in place.
async fn handle_fleet_update(
    session: &egregore_botnet::leaf::LeafSession,
    release_key: &Option<egregore_updates::artifact::ReleaseKey>,
    sig: &str,
    artifact: &[u8],
) {
    let report = |text: String| {
        let frame = Frame::new("c", &[&format!("update: {text}")]);
        let outbound = session.outbound.clone();
        async move {
            let _ = outbound.send(frame).await;
        }
    };
    let Some(key) = release_key else {
        eprintln!(
            "egregore: UPDATE rejected — no release key pinned in \
             this leaf config ({} bytes discarded)",
            artifact.len()
        );
        report("rejected — leaf has no pinned release key".to_string()).await;
        return;
    };
    if let Err(err) = key.verify(artifact, sig) {
        eprintln!(
            "egregore: SECURITY: UPDATE rejected — signature \
             verification failed ({err}); running version untouched"
        );
        report(format!("rejected — {err}")).await;
        return;
    }
    eprintln!(
        "egregore: UPDATE verified ({} bytes) — installing",
        artifact.len()
    );
    report("verified — installing".to_string()).await;
    match egregore_updates::install::current_exe() {
        Ok(exe) => match egregore_updates::install::install_atomic(&exe, artifact) {
            Ok(()) => {
                eprintln!("egregore: UPDATE installed — restarting");
                report("installed — restarting".to_string()).await;
                // Give the report a beat to flush, then replace the
                // process (reconnect + full state re-derivation
                // follow).
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                if let Err(err) = egregore_updates::install::re_exec() {
                    eprintln!("egregore: UPDATE re-exec failed: {err}");
                }
            }
            Err(err) => {
                eprintln!(
                    "egregore: UPDATE install failed ({err}) — \
                     previous binary restored"
                );
                report(format!("install failed — {err}")).await;
            }
        },
        Err(err) => {
            eprintln!("egregore: UPDATE cannot locate own executable: {err}");
            report(format!("cannot locate executable — {err}")).await;
        }
    }
}

/// Both sync-completion signals arrived: validate, swap the replica,
/// and report readiness.
async fn complete_full_sync(
    hub_name: &str,
    session: &LeafSession,
    replica: &Arc<ArcSwap<StateDocument>>,
    assembler: &mut SyncAssembler,
) {
    match assembler.finish() {
        Ok(document) => {
            let users = document.users.len();
            let channels = document.channels.len();
            let masks = document
                .channels
                .values()
                .map(|channel| channel.masks.len())
                .sum::<usize>();
            replica.store(Arc::new(document));
            eprintln!(
                "egregore: state synced from `{hub_name}`: {users} \
                 user(s), {channels} channel(s), {masks} mask(s), \
                 schema v{}",
                doc::SCHEMA_VERSION
            );
            // Report readiness — deltas may flow from here on.
            let _ = session
                .outbound
                .send(Frame::new("s", &["rd", &doc::SCHEMA_VERSION.to_string()]))
                .await;
        }
        Err(reason) => {
            eprintln!(
                "egregore: ERROR: full sync from `{hub_name}` rejected \
                 ({reason}); keeping the current replica"
            );
        }
    }
}

async fn handle_leaf_tandem_event(
    hub_name: &str,
    session: &LeafSession,
    replica: &Arc<ArcSwap<StateDocument>>,
    assembler: &mut SyncAssembler,
    event: &LeafTandemEvent,
) {
    match event {
        LeafTandemEvent::Linked {
            hub_nick,
            hub_version,
            known_bots,
        } => {
            let version = hub_version
                .as_ref()
                .map(|(buildts, commit, _, _)| format!(" version {buildts}/{commit}"))
                .unwrap_or_default();
            let net = if known_bots.is_empty() {
                "empty net".to_string()
            } else {
                format!("net: {}", known_bots.join(", "))
            };
            eprintln!("egregore: tandem linked to `{hub_nick}`{version} ({net}) via `{hub_name}`");
        }
        LeafTandemEvent::Frame(frame) => {
            handle_hub_frame(hub_name, session, replica, assembler, frame).await;
        }
        LeafTandemEvent::Rtt { millis } => {
            eprintln!("egregore: hub `{hub_name}` RTT {millis}ms");
        }
        LeafTandemEvent::DroppedLine { reason } => {
            eprintln!("egregore: hub `{hub_name}` sent a bad line: {reason}");
        }
        LeafTandemEvent::Unlinked { reason } => {
            eprintln!("egregore: tandem link to `{hub_name}` ended: {reason}");
        }
    }
}

/// Hub-originated tandem frames: share deltas plus raw logging for
/// everything else. The `s !` completion path lives in
/// [`complete_full_sync`] (driven by the two-signal handshake).
async fn handle_hub_frame(
    hub_name: &str,
    _session: &LeafSession,
    replica: &Arc<ArcSwap<StateDocument>>,
    _assembler: &mut SyncAssembler,
    frame: &Frame,
) {
    if frame.code != "s" {
        eprintln!(
            "egregore: tandem frame from hub `{hub_name}`: {}",
            frame.render()
        );
        return;
    }
    // Control markers (`!`, `rd`) are handled by the two-signal sync
    // handshake, not the delta path.
    if matches!(frame.arg(0), Some("!") | Some("rd") | None) {
        return;
    }
    // A share delta: apply to the replica in place.
    match ShareDelta::parse(&frame.args) {
        Ok(delta) => {
            let mut next = (*replica.load_full()).clone();
            delta.apply(&mut next);
            replica.store(Arc::new(next));
        }
        Err(err) => {
            eprintln!(
                "egregore: hub `{hub_name}` sent a bad share frame \
                 (`{}`): {err}",
                frame.render()
            );
        }
    }
}

fn report_connect_error(err: &ClientError) {
    report_leaf_event(&client::connect_error_event(err));
}

fn report_leaf_event(event: &LeafEvent) {
    match event {
        LeafEvent::Connected { hub, subsystems } => {
            eprintln!(
                "egregore: linked to hub `{hub}` (subsystems: {})",
                subsystems.join(", ")
            );
        }
        LeafEvent::HostKeyMismatch {
            hub,
            pinned_fingerprint,
            presented_fingerprint,
        } => {
            eprintln!(
                "egregore: SECURITY: hub `{hub}` presented host key \
                 {presented_fingerprint} but the config pins \
                 {pinned_fingerprint}; refusing (update the `hostkey` \
                 field deliberately if the hub key really changed)"
            );
        }
        LeafEvent::AuthRejected { hub } => {
            eprintln!(
                "egregore: hub `{hub}` rejected our public key — is it in \
                 the hub's authorized_keys with the right handle comment?"
            );
        }
        LeafEvent::ConnectFailed { hub, detail } => {
            eprintln!("egregore: cannot reach hub `{hub}`: {detail}");
        }
        LeafEvent::Disconnected { hub, detail } => {
            eprintln!(
                "egregore: link to hub `{hub}` lost ({detail}); \
                 reconnecting with backoff"
            );
        }
    }
}

/// Load the leaf identity key: inline `privkey` or `privkey_path`
/// (path form enforces 0600 and Ed25519 via the hostkey loader).
fn load_leaf_identity(
    cfg: &LeafConfig,
) -> Result<egregore_ssh::russh::keys::PrivateKey, Box<dyn Error>> {
    if let Some(pem) = &cfg.privkey {
        let key = egregore_ssh::russh::keys::PrivateKey::from_openssh(pem)
            .map_err(|err| format!("the inline `privkey` is not a valid OpenSSH key: {err}"))?;
        enforce_ed25519(&key)?;
        return Ok(key);
    }
    let path = cfg
        .privkey_path
        .clone()
        .unwrap_or_else(|| PathBuf::from(""));
    let key = hostkey::load(&path).map_err(|err| format!("cannot load `privkey_path`: {err}"))?;
    Ok(key)
}

fn enforce_ed25519(key: &egregore_ssh::russh::keys::PrivateKey) -> Result<(), Box<dyn Error>> {
    if key.algorithm() != egregore_ssh::russh::keys::Algorithm::Ed25519 {
        return Err(format!("leaf identity must be Ed25519, got {}", key.algorithm()).into());
    }
    Ok(())
}

fn resolve_handle(cfg: &LeafConfig) -> String {
    if let Some(handle) = cfg.handle.as_deref() {
        return handle.to_string();
    }
    #[cfg(unix)]
    {
        match nix::unistd::gethostname() {
            Ok(name) => name.to_string_lossy().into_owned(),
            Err(_) => "unknown-leaf".to_string(),
        }
    }
    #[cfg(not(unix))]
    {
        "unknown-leaf".to_string()
    }
}

/// Extract the nick suffix from an SSH user (`handle/nick`).
fn nick_from_user(user: &str) -> Option<&str> {
    let (_, nick) = user.rsplit_once('/')?;
    if nick.is_empty() {
        None
    } else {
        Some(nick)
    }
}

// ---------------------------------------------------------------------
// Hub side
// ---------------------------------------------------------------------

/// Adapt an SSH subsystem channel writer to the botnet `LinkWriter`
/// (the ssh crate cannot depend on the botnet crate); counts botnet
/// tx bytes for the traffic accounting surface.
struct SshLinkWriter(Arc<ChannelWriter>, Option<Arc<HubObs>>);

impl LinkWriter for SshLinkWriter {
    fn write_bytes<'a>(
        &'a self,
        bytes: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        if let Some(obs) = &self.1 {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            obs.traffic.record(
                egregore_observability::traffic::TrafficClass::Botnet,
                egregore_observability::traffic::Dir::Tx,
                bytes.len() as u64,
                now,
            );
        }
        Box::pin(self.0.write(bytes))
    }

    fn disconnect<'a>(
        &'a self,
        reason: String,
    ) -> Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        Box::pin(self.0.disconnect(reason))
    }
}

/// Observability handles shared with the replication engine.
struct HubObs {
    telemetry: Arc<egregore_observability::logger::Telemetry>,
    metrics: Arc<egregore_observability::metrics::Metrics>,
    traffic: Arc<egregore_observability::traffic::TrafficAccountant>,
}

/// Hub-side replication engine state (owned by one task).
struct SyncEngine {
    /// Sync-subsystem writers by nick.
    writers: HashMap<String, Arc<ChannelWriter>>,
    /// Update-subsystem writers by nick (fleet deploys).
    update_writers: HashMap<String, Arc<ChannelWriter>>,
    /// Reported buildts per bot (deploy version comparison).
    bot_buildts: HashMap<String, u64>,
    /// Nicks that completed the tandem handshake.
    linked: HashSet<String>,
    /// Mid-resync leaves: a journal is present until the readiness
    /// report arrives (`s rd`).
    syncing: HashMap<String, ReplayJournal>,
}

impl SyncEngine {
    fn new() -> Self {
        Self {
            writers: HashMap::new(),
            update_writers: HashMap::new(),
            bot_buildts: HashMap::new(),
            linked: HashSet::new(),
            syncing: HashMap::new(),
        }
    }

    fn forget(&mut self, nick: &str) {
        self.writers.remove(nick);
        self.update_writers.remove(nick);
        self.bot_buildts.remove(nick);
        self.linked.remove(nick);
        self.syncing.remove(nick);
    }
}

/// Hub runtime: run the SSH listener, tandem core, and state store
/// until SIGTERM/SIGINT.
pub async fn run_hub(cfg: HubConfig) -> Result<(), Box<dyn Error>> {
    let state_dir = cfg
        .state
        .path
        .parent()
        .map(PathBuf::from)
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."));
    let hostkey_path = state_dir.join("hostkey.ed25519");
    let hostkey = hostkey::load_or_generate(&hostkey_path)
        .map_err(|err| format!("host key at `{}`: {err}", hostkey_path.display()))?;
    let hostkey_b64 = hostkey::public_key_base64(&hostkey);
    let fingerprint = egregore_ssh::fingerprint::sha256(hostkey.public_key());

    let keys = AuthorizedKeys::load(&cfg.hubs.authorized_keys_path).map_err(|err| {
        format!(
            "authorized_keys at `{}`: {err}",
            cfg.hubs.authorized_keys_path.display()
        )
    })?;

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", cfg.hubs.port))
        .await
        .map_err(|err| {
            format!(
                "cannot bind the SSH listener on port {}: {err}",
                cfg.hubs.port
            )
        })?;

    eprintln!(
        "egregore: hub `{}` up — ssh :{} ({fingerprint})",
        cfg.hubs.name, cfg.hubs.port
    );
    eprintln!("egregore: pin this into leaf configs (`hostkey`): {hostkey_b64}");
    for handle in keys.handles() {
        eprintln!("egregore: authorized leaf: {handle}");
    }
    for warning in keys.warnings() {
        eprintln!("egregore: authorized_keys warning: {warning}");
    }

    // ---- State store: secret, load, bootstrap, actor. ----
    let secret_ref = cfg.state.master_secret_ref.clone().ok_or_else(|| {
        "hub config needs `state.master_secret_ref` (e.g. \
         `env:EGREGORE_MASTER_SECRET`) — the state encryption key is \
         derived from it"
            .to_string()
    })?;
    let secret = store_crypto::resolve_secret_ref(&secret_ref)
        .map_err(|err| format!("master secret: {err}"))?;
    let key = *store_crypto::derive_key(secret.as_str());

    let report = store_persist::load_or_empty(&cfg.state.path, &key);
    for alarm in &report.alarms {
        eprintln!("egregore: STATE {alarm}");
    }
    let mut document = report.document;
    ensure_master_admin(&mut document, &cfg)?;
    if report.fresh {
        eprintln!(
            "egregore: fresh state at `{}` (schema v{})",
            cfg.state.path.display(),
            doc::SCHEMA_VERSION
        );
    } else {
        eprintln!(
            "egregore: state loaded from `{}` ({} user(s), {} channel(s))",
            cfg.state.path.display(),
            document.users.len(),
            document.channels.len()
        );
    }

    // Observability (§14): telemetry (console + JSON log), metrics,
    // traffic accounting, DNS cache, timer inventory.
    let telemetry = egregore_observability::logger::Telemetry::new(
        egregore_observability::logger::TelemetryConfig::from_env(Some(
            state_dir.join("egregore.log.jsonl"),
        )),
    );
    telemetry.start();
    let metrics = std::sync::Arc::new(egregore_observability::metrics::Metrics::new());
    let traffic = std::sync::Arc::new(egregore_observability::traffic::TrafficAccountant::new(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    ));
    let dns = std::sync::Arc::new(egregore_observability::dns::DnsCache::new(
        std::time::Duration::from_secs(300),
    ));
    let timers = std::sync::Arc::new(egregore_observability::timers::TimerRegistry::new());
    timers.register("web-session-sweeper", std::time::Duration::from_secs(60));
    timers.register("console-autoaway", std::time::Duration::from_secs(60));
    timers.register("tls-watch", std::time::Duration::from_secs(60));
    timers.register("timesync-beacon", std::time::Duration::from_secs(60));

    let (deltas_tx, deltas_rx) = tokio::sync::mpsc::channel::<ShareDelta>(256);
    let (deploy_tx, deploy_rx) = tokio::sync::mpsc::channel::<egregore_web::mgmt::DeployJob>(16);
    let release_key = cfg
        .release_key
        .as_deref()
        .and_then(egregore_updates::artifact::ReleaseKey::from_hex);
    if cfg.release_key.is_some() && release_key.is_none() {
        eprintln!("egregore: WARNING: hub release_key is set but malformed");
    }
    let artifacts_dir = cfg
        .artifacts_dir
        .clone()
        .unwrap_or_else(|| state_dir.join("artifacts"));
    let actor = Arc::new(state_actor::run_actor(
        document,
        cfg.state.path.clone(),
        key,
        deltas_tx,
    ));
    // Persist immediately: a freshly loaded or bootstrapped document
    // must exist on disk (and rotate a `~` base) before serving, so
    // crash recovery and export always have a generation to fall
    // back to.
    if let Err(err) = actor.save().await {
        eprintln!("egregore: initial state save failed: {err}");
    }
    // State-ownership lock: while this process lives, direct-to-disk
    // state tooling (gen-leaf-config --authorize, import-state)
    // refuses to race us.
    if let Err(err) = egregore_store::hublock::acquire(&cfg.state.path) {
        eprintln!(
            "egregore: WARNING: cannot write the hub lock (`{}{}`): {err}",
            cfg.state.path.display(),
            ".hublock"
        );
    }

    let (buildts, commit) = version_stamp();
    let mut tandem = egregore_botnet::hub::run_hub(
        HubIdentity {
            nick: cfg.hubs.name.clone(),
            buildts,
            commit,
            fflags: 0,
        },
        HubOptions::default(),
    )
    .await;
    let attach = tandem.attach.clone();
    let sender = tandem.sender();

    // Subsystem links from the SSH layer, routed by subsystem.
    let (links_tx, links_rx) = tokio::sync::mpsc::channel::<server::SubsystemLink>(16);

    let shared = std::sync::Arc::new(server::Shared::new(keys));
    let (events_tx, mut events_rx) = tokio::sync::mpsc::channel(256);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ssh = tokio::spawn(server::serve(
        listener,
        hostkey,
        shared,
        events_tx,
        links_tx,
        shutdown_rx,
    ));

    // Web management plane (§8.4): TLS-only axum behind the state
    // actor, with a session sweeper.
    let web_state: egregore_web::http::SharedWeb =
        std::sync::Arc::new(egregore_web::http::WebState {
            actor: Arc::clone(&actor),
            hub_name: cfg.hubs.name.clone(),
            sessions: tokio::sync::Mutex::new(egregore_web::auth::SessionStore::new()),
            throttle: tokio::sync::Mutex::new(egregore_web::auth::LoginThrottle::new()),
            irc_auth: tokio::sync::Mutex::new(egregore_web::irc_auth::IrcAuth::new()),
            netview: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            tandem: sender.clone(),
            deploy: deploy_tx.clone(),
            telemetry: std::sync::Arc::clone(&telemetry),
            metrics: std::sync::Arc::clone(&metrics),
            traffic: std::sync::Arc::clone(&traffic),
            dns: std::sync::Arc::clone(&dns),
            timers: std::sync::Arc::clone(&timers),
            metrics_enabled: cfg.metrics_enabled.unwrap_or(false),
            fake_counts: tandem.fake_counts_shared(),
            console: std::sync::Arc::new(tokio::sync::Mutex::new(
                egregore_web::mgmt::ConsoleHub::new(),
            )),
            authorized_keys_path: cfg.hubs.authorized_keys_path.clone(),
            hostkey_path: hostkey_path.clone(),
            hub_host: cfg.hubs.host.clone(),
            hub_port: cfg.hubs.port,
        });
    let web_addr = std::net::SocketAddr::new(
        cfg.web_listen
            .addr
            .parse()
            .unwrap_or_else(|_| std::net::IpAddr::from([0, 0, 0, 0])),
        cfg.web_listen.port,
    );
    let web_tls: Option<egregore_web::http::TlsMaterial> = match egregore_web::http::load_tls(
        cfg.web_tls.as_ref().map(|tls| tls.cert.as_path()),
        cfg.web_tls.as_ref().map(|tls| tls.key.as_path()),
        &[cfg.hubs.host.clone(), cfg.hubs.name.clone()],
    ) {
        Ok(tls) => Some(tls),
        Err(err) => {
            eprintln!("egregore: web plane disabled ({err})");
            None
        }
    };
    let web = match web_tls {
        Some(tls) => {
            let state = Arc::clone(&web_state);
            let shutdown = shutdown_tx.subscribe();
            Some(tokio::spawn(async move {
                if let Err(err) = egregore_web::http::serve(state, web_addr, tls, shutdown).await {
                    eprintln!("egregore: web plane stopped: {err}");
                }
            }))
        }
        None => None,
    };
    let sweeper_state = Arc::clone(&web_state);
    let lock_state_path = cfg.state.path.clone();
    let sweeper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            egregore_store::hublock::refresh(&lock_state_path);
            let mut sessions = sweeper_state.sessions.lock().await;
            let reaped = sessions.sweep(std::time::Instant::now());
            let mut irc = sweeper_state.irc_auth.lock().await;
            let _ = irc.sweep(std::time::Instant::now());
            if reaped > 0 {
                eprintln!("egregore: web sessions reaped: {reaped}");
            }
        }
    });

    // Console-idle auto-away (dcc-autoaway, default 1800s): when the
    // web console goes idle (or empties), the fleet's bots go away in
    // their persona voice via rc; activity brings them back.
    let away_state = Arc::clone(&web_state);
    let away_sender = sender.clone();
    let console_away = tokio::spawn(async move {
        let mut away_sent = false;
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            let threshold = away_state
                .actor
                .snapshot()
                .settings
                .get("dcc-autoaway")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1800);
            if threshold == 0 {
                continue;
            }
            let (idle, linked) = {
                let console = away_state.console.lock().await;
                let idle = console.idle_secs(std::time::Instant::now());
                let linked: Vec<String> = away_state.netview.lock().await.keys().cloned().collect();
                (idle, linked)
            };
            let console_active =
                away_state.console.lock().await.has_clients() && idle < threshold.saturating_mul(3);
            if !away_sent && !linked.is_empty() && idle >= threshold {
                for bot in &linked {
                    let _ = away_sender
                        .send_to(
                            bot,
                            Frame::from_args(
                                "rc",
                                vec![
                                    "web:console@hub".to_string(),
                                    format!("cmd@{bot}"),
                                    "away".to_string(),
                                ],
                            ),
                        )
                        .await;
                }
                away_sent = true;
                eprintln!("egregore: console idle {idle}s — fleet auto-away");
            } else if away_sent && console_active {
                for bot in &linked {
                    let _ = away_sender
                        .send_to(
                            bot,
                            Frame::from_args(
                                "rc",
                                vec![
                                    "web:console@hub".to_string(),
                                    format!("cmd@{bot}"),
                                    "back".to_string(),
                                ],
                            ),
                        )
                        .await;
                }
                away_sent = false;
                eprintln!("egregore: console active — fleet back");
            }
        }
    });

    // Timesync beacon (§14): the hub's clock to all links every
    // 60s; leaves normalize their forwarded log timestamps.
    {
        let beacon_state = Arc::clone(&web_state);
        let beacon_sender = sender.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                interval.tick().await;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let frame = Frame::from_args("ts", egregore_observability::lo::encode_ts(now));
                let bots: Vec<String> = beacon_state.netview.lock().await.keys().cloned().collect();
                for bot in bots {
                    let _ = beacon_sender.send_to(&bot, frame.clone()).await;
                }
            }
        });
    }

    // SSH event logger.
    let ssh_events = tokio::spawn(async move {
        while let Some(event) = events_rx.recv().await {
            report_hub_event(&event);
        }
    });

    // Tandem event forwarder: logs everything, maintains the web
    // plane's live bot view, and forwards the replication-relevant
    // events to the engine.
    let (engine_tx, engine_rx) = tokio::sync::mpsc::channel::<HubTandemEvent>(64);
    let netview_state = Arc::clone(&web_state);
    let obsv = Arc::clone(&web_state);
    let forwarder = tokio::spawn(async move {
        // Bots seen up before: a later BotUp for the same nick is a
        // task restart (reconnect after down/displacement).
        let mut seen_up: std::collections::HashSet<String> = std::collections::HashSet::new();
        while let Some(event) = tandem.next_event().await {
            report_hub_tandem_event(&event);
            // Fake-message counters (§14): cumulative per-nick spoofs.
            for (bot, total) in tandem.fake_counts() {
                obsv.metrics
                    .set("fake_messages_total", &[("bot", bot.as_str())], total);
            }
            // Botnet rx accounting: decoded frame payloads inbound
            // from the net (tx is counted at the link writers).
            if let HubTandemEvent::Frame { frame, .. } = &event {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let frame_bytes = frame
                    .args
                    .iter()
                    .map(|arg| u64::try_from(arg.len()).unwrap_or(0).saturating_add(1))
                    .fold(
                        u64::try_from(frame.code.len())
                            .unwrap_or(0)
                            .saturating_add(1),
                        u64::saturating_add,
                    );
                obsv.traffic.record(
                    egregore_observability::traffic::TrafficClass::Botnet,
                    egregore_observability::traffic::Dir::Rx,
                    frame_bytes,
                    now,
                );
            }
            // Metrics surface (§14).
            match &event {
                HubTandemEvent::BotUp { nick, .. } => {
                    if seen_up.contains(nick) {
                        obsv.metrics.incr("task_restarts_total", &[("bot", nick)]);
                    }
                    seen_up.insert(nick.clone());
                    obsv.metrics
                        .set("link_state", &[("bot", nick), ("state", "up")], 1);
                }
                HubTandemEvent::BotDown { nick, .. } | HubTandemEvent::Displaced { nick } => {
                    obsv.metrics
                        .set("link_state", &[("bot", nick), ("state", "down")], 1);
                }
                HubTandemEvent::Rtt { nick, millis } => {
                    obsv.metrics.set("rtt_ms", &[("bot", nick)], *millis);
                }
                HubTandemEvent::DroppedLine { .. } => {
                    obsv.metrics.incr("tandem_dropped_total", &[]);
                }
                HubTandemEvent::ImposterBlocked { link_nick, .. } => {
                    obsv.metrics
                        .incr("imposter_blocked_total", &[("bot", link_nick)]);
                }
                HubTandemEvent::Frame { from, frame } if frame.code == "df" => {
                    // Op-cookie / hijack deflags carry the failure
                    // class in the policy argument.
                    if frame.arg(1) == Some("cookie") || frame.arg(1) == Some("hijack") {
                        obsv.metrics
                            .incr("op_cookie_failures_total", &[("bot", from)]);
                    }
                }
                HubTandemEvent::Frame { from, frame } if frame.code == "td" => {
                    // Traceroute reply (t/td runtime): the leaf stamps
                    // with its timesync-normalized clock; the hub
                    // receipt minus the stamp is the per-hop timing.
                    if let Some((bot, stamp)) = frame
                        .arg(1)
                        .and_then(|hop| hop.split_once('@'))
                        .and_then(|(bot, stamp)| stamp.parse::<u64>().ok().map(|s| (bot, s)))
                    {
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis())
                            .unwrap_or(0);
                        let delta = u64::try_from(now_ms).unwrap_or(0).saturating_sub(stamp);
                        let origin = frame.arg(0).unwrap_or("hub").to_string();
                        let line = format!("trace {origin}: hub → {bot} {delta}ms (return leg)");
                        obsv.telemetry.log(
                            egregore_observability::classes::Class::Botnet,
                            &from,
                            &line,
                        );
                        obsv.console.lock().await.broadcast_class(&line, 't').await;
                    }
                }
                HubTandemEvent::Frame { from, frame } if frame.code == "lo" => {
                    // Forwarded leaf telemetry: console + registry.
                    if let Some(log) = egregore_observability::lo::decode_lo(&frame.args) {
                        if let Some(rest) = log.message.strip_prefix("metric ") {
                            // metric <name> <k=v,k=v|-> <value>
                            let parts: Vec<&str> = rest.split(' ').collect();
                            if let [name, label_spec, value_spec] = parts.as_slice() {
                                let labels: Vec<(String, String)> = if *label_spec == "-" {
                                    Vec::new()
                                } else {
                                    label_spec
                                        .split(',')
                                        .filter_map(|pair| {
                                            pair.split_once('=')
                                                .map(|(k, v)| (k.to_string(), v.to_string()))
                                        })
                                        .collect()
                                };
                                let label_refs: Vec<(&str, &str)> = labels
                                    .iter()
                                    .map(|(k, v)| (k.as_str(), v.as_str()))
                                    .collect();
                                if let Ok(value) = value_spec.parse::<u64>() {
                                    obsv.metrics.set(name, &label_refs, value);
                                    continue;
                                }
                            }
                        }
                        let line = format!(
                            "[{} {}] {}",
                            log.from,
                            egregore_observability::logger::civil_stamp(log.ts_unix),
                            log.message
                        );
                        obsv.telemetry.log(log.class, &log.from, &line);
                        obsv.console
                            .lock()
                            .await
                            .broadcast_class(&line, log.class.letter())
                            .await;
                    }
                }
                _ => {}
            }
            match &event {
                HubTandemEvent::BotUp { nick, version } => {
                    let rendered = version
                        .as_ref()
                        .map(|(buildts, commit, _, _)| format!("{buildts}/{commit}"))
                        .unwrap_or_else(|| "unknown".to_string());
                    netview_state.netview.lock().await.insert(
                        nick.clone(),
                        egregore_web::http::BotLive {
                            version: rendered,
                            rtt_ms: None,
                        },
                    );
                }
                HubTandemEvent::BotDown { nick, .. } | HubTandemEvent::Displaced { nick } => {
                    netview_state.netview.lock().await.remove(nick);
                }
                HubTandemEvent::Rtt { nick, millis } => {
                    let mut view = netview_state.netview.lock().await;
                    if let Some(entry) = view.get_mut(nick) {
                        entry.rtt_ms = Some(*millis);
                    }
                }
                // Console relay (partyline producer): `c` frames
                // from leaves carry `origin text` — broadcast to
                // the connected web console clients.
                HubTandemEvent::Frame { from, frame } if frame.code == "c" => {
                    let line = frame.args.join(" ");
                    if !line.is_empty() {
                        let bytes = line.len() as u64;
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        obsv.traffic.record(
                            egregore_observability::traffic::TrafficClass::Console,
                            egregore_observability::traffic::Dir::Rx,
                            bytes,
                            now,
                        );
                        netview_state
                            .console
                            .lock()
                            .await
                            .broadcast_class(&format!("{from}: {line}"), 'o')
                            .await;
                    }
                }
                _ => {}
            }
            let relevant = match &event {
                HubTandemEvent::BotUp { .. }
                | HubTandemEvent::BotDown { .. }
                | HubTandemEvent::Displaced { .. } => true,
                // `s` = replication, `kl` = killed-bot reports,
                // `df` = deflag recommendations (fight lockdowns).
                HubTandemEvent::Frame { frame, .. } => {
                    frame.code == "s" || frame.code == "kl" || frame.code == "df"
                }
                _ => false,
            };
            if relevant && engine_tx.send(event).await.is_err() {
                break;
            }
        }
    });

    // The replication engine: one task owning link routing, the sync
    // lifecycle, delta fanout with journals, delegated mutations,
    // and fleet deploys.
    let hub_obs = Arc::new(HubObs {
        telemetry: Arc::clone(&telemetry),
        metrics: Arc::clone(&metrics),
        traffic: Arc::clone(&traffic),
    });
    let engine = tokio::spawn(replication_engine(
        Arc::clone(&actor),
        attach,
        sender,
        links_rx,
        engine_rx,
        deltas_rx,
        deploy_rx,
        release_key,
        artifacts_dir,
        Some(Arc::clone(&hub_obs)),
        shutdown_tx.subscribe(),
    ));

    wait_for_signal().await;
    eprintln!("egregore: hub `{}` stopping", cfg.hubs.name);
    let _ = shutdown_tx.send(true);
    let _ = ssh.await;
    engine.abort();
    let _ = engine.await;
    forwarder.abort();
    ssh_events.abort();
    sweeper.abort();
    console_away.abort();
    if let Some(web) = web {
        web.abort();
    }
    telemetry.stop();
    // The engine task is aborted, so this Arc is unique again: final
    // flush of dirty state.
    match Arc::try_unwrap(actor) {
        Ok(actor) => {
            if let Err(err) = actor.shutdown().await {
                eprintln!("egregore: final state save failed: {err}");
            }
        }
        Err(_) => eprintln!("egregore: state actor still shared at shutdown"),
    }
    if let Err(err) = egregore_store::hublock::release(&cfg.state.path) {
        eprintln!("egregore: hub lock release failed: {err}");
    }
    Ok(())
}

/// The replication engine task (hub side): routes subsystem links,
/// runs the full-sync lifecycle, fans deltas out with per-leaf replay
/// journals, and accepts delegated leaf mutations.
#[allow(clippy::too_many_arguments)]
async fn replication_engine(
    actor: Arc<state_actor::StateActor>,
    attach: tokio::sync::mpsc::Sender<Link>,
    sender: TandemHubSender,
    mut links_rx: tokio::sync::mpsc::Receiver<server::SubsystemLink>,
    mut engine_rx: tokio::sync::mpsc::Receiver<HubTandemEvent>,
    mut deltas_rx: tokio::sync::mpsc::Receiver<ShareDelta>,
    mut deploy_rx: tokio::sync::mpsc::Receiver<egregore_web::mgmt::DeployJob>,
    release_key: Option<egregore_updates::artifact::ReleaseKey>,
    artifacts_dir: PathBuf,
    obs: Option<Arc<HubObs>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut engine = SyncEngine::new();
    // Killed-bot reports within the escalation window (kl).
    let mut kills: HashMap<String, std::time::Instant> = HashMap::new();
    // Queue-depth gauges (§14): refreshed each engine-loop wake.
    let queue_gauges = |links_rx: &tokio::sync::mpsc::Receiver<server::SubsystemLink>,
                        engine_rx: &tokio::sync::mpsc::Receiver<HubTandemEvent>,
                        deltas_rx: &tokio::sync::mpsc::Receiver<ShareDelta>,
                        deploy_rx: &tokio::sync::mpsc::Receiver<egregore_web::mgmt::DeployJob>,
                        obs: &Option<Arc<HubObs>>| {
        if let Some(obs) = obs {
            for (queue, depth) in [
                ("links", links_rx.len()),
                ("engine", engine_rx.len()),
                ("deltas", deltas_rx.len()),
                ("deploy", deploy_rx.len()),
            ] {
                obs.metrics.set(
                    "queue_depth",
                    &[("queue", queue)],
                    u64::try_from(depth).unwrap_or(0),
                );
            }
        }
    };
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            link = links_rx.recv() => {
                let Some(link) = link else { break };
                match link.subsystem.as_str() {
                    server::SUBSYSTEM_TANDEM => {
                        // Link-peer gate (spec: bots without a bot
                        // record carrying global op are refused): the
                        // SSH key authenticated the leaf, the state
                        // decides whether this bot may join the net.
                        let nick = nick_from_user(&link.user).unwrap_or_default().to_string();
                        let allowed = actor
                            .snapshot()
                            .user(&nick)
                            .map(egregore_store::users::link_peer_allowed)
                            .unwrap_or(false);
                        if !allowed {
                            eprintln!(
                                "egregore: SECURITY: refusing link from \
                                 `{nick}` — no bot record with `+o` (run \
                                 `gen-leaf-config --authorize` on the hub)"
                            );
                            link.writer
                                .disconnect("no bot record with channel-op access".to_string())
                                .await;
                            continue;
                        }
                        let converted = Link {
                            user: link.user.clone(),
                            reader: link.reader,
                            writer: Arc::new(SshLinkWriter(
                                link.writer,
                                obs.as_ref().map(Arc::clone),
                            )),
                        };
                        if attach.send(converted).await.is_err() {
                            break;
                        }
                    }
                    server::SUBSYSTEM_SYNC => {
                        if let Some(nick) = nick_from_user(&link.user) {
                            let nick = nick.to_string();
                            engine.writers.insert(nick.clone(), link.writer);
                            maybe_start_full_sync(&mut engine, &actor, &sender, &nick).await;
                        }
                    }
                    server::SUBSYSTEM_UPDATE => {
                        if let Some(nick) = nick_from_user(&link.user) {
                            eprintln!(
                                "egregore: update channel registered for `{nick}`"
                            );
                            engine
                                .update_writers
                                .insert(nick.to_string(), link.writer);
                        }
                    }
                    _ => {}
                }
            }
            event = engine_rx.recv() => {
                let Some(event) = event else { continue };
                match event {
                    HubTandemEvent::BotUp { nick, version } => {
                        if let Some((buildts, ..)) = version {
                            engine.bot_buildts.insert(nick.clone(), buildts);
                        }
                        engine.linked.insert(nick.clone());
                        maybe_start_full_sync(&mut engine, &actor, &sender, &nick).await;
                    }
                    HubTandemEvent::BotDown { nick, .. }
                    | HubTandemEvent::Displaced { nick } => {
                        engine.forget(&nick);
                    }
                    HubTandemEvent::Frame { from, frame } => {
                        if frame.code == "kl" {
                            handle_kill_report(
                                &actor, &sender, &mut engine, &mut kills, &from, &frame,
                            )
                            .await;
                        } else if frame.code == "df" {
                            handle_deflag(&actor, &sender, &mut engine, &frame).await;
                        } else {
                            handle_leaf_share(&actor, &sender, &mut engine, &from, *frame)
                                .await;
                        }
                    }
                    _ => {}
                }
            }
            delta = deltas_rx.recv() => {
                let Some(delta) = delta else { break };
                fan_out_delta(&mut engine, &sender, delta).await;
            }
            deploy = deploy_rx.recv() => {
                let Some(deploy) = deploy else { continue };
                handle_deploy(
                    &actor, &mut engine, &release_key, &artifacts_dir, &obs, deploy,
                )
                .await;
            }
            else => break,
        }
        queue_gauges(&links_rx, &engine_rx, &deltas_rx, &deploy_rx, &obs);
    }
}

/// `kl <nick>` reports: count distinct killed bots in a 60-second
/// window; at the kill threshold apply the fleet defensive posture
/// (`+closed +bitch +backup` on every channel), announce it on the
/// net, and force a full resync so every leaf's policy picks the
/// flags up.
async fn handle_kill_report(
    actor: &Arc<state_actor::StateActor>,
    sender: &TandemHubSender,
    engine: &mut SyncEngine,
    kills: &mut HashMap<String, std::time::Instant>,
    from: &str,
    frame: &Frame,
) {
    let nick = frame.arg(0).unwrap_or(from).to_string();
    let now = std::time::Instant::now();
    kills.retain(|_, at| now.saturating_duration_since(*at) <= std::time::Duration::from_secs(60));
    kills.insert(nick, now);
    let dead = u32::try_from(kills.len()).unwrap_or(0);
    if dead < egregore_channels::coordination::KILL_THRESHOLD {
        return;
    }
    eprintln!(
        "egregore: SECURITY: kill threshold crossed ({dead} bots in 60s) \
         — applying +closed +bitch +backup fleet-wide"
    );
    let outcome = actor
        .mutate(Box::new(|doc: &mut StateDocument| {
            for channel in doc.channels.values_mut() {
                channel.chanflags =
                    egregore_channels::coordination::escalation_flags(channel.chanflags);
            }
            Ok(None)
        }))
        .await;
    if let Err(reason) = outcome {
        eprintln!("egregore: kill escalation mutation failed: {reason}");
    }
    let linked: Vec<String> = engine.linked.iter().cloned().collect();
    for nick in &linked {
        let _ = sender
            .send_to(
                nick,
                Frame::from_args(
                    "aw",
                    vec![format!(
                        "kill-threshold crossed ({dead} bots killed) — \
                         fleet locked down (+closed +bitch +backup)"
                    )],
                ),
            )
            .await;
        let _ = sender
            .send_to(
                nick,
                Frame::from_args("kl", vec!["!".to_string(), dead.to_string()]),
            )
            .await;
        maybe_start_full_sync(engine, actor, sender, nick).await;
    }
    kills.clear();
}

/// `df <chan> <policy>` deflag recommendations. `fight` (netfight
/// past the threshold on a +protect channel) applies the do_protect
/// lockdown — `+bitch +botbitch +backup` on that channel in shared
/// state — and forces a resync so every leaf's policy picks it up.
/// Other policies are logged (the engine already applied its local
/// response).
async fn handle_deflag(
    actor: &Arc<state_actor::StateActor>,
    sender: &TandemHubSender,
    engine: &mut SyncEngine,
    frame: &Frame,
) {
    let (Some(channel), Some(policy)) = (frame.arg(0), frame.arg(1)) else {
        return;
    };
    if policy != "fight" {
        eprintln!("egregore: deflag {channel} {policy} (logged)");
        return;
    }
    eprintln!(
        "egregore: SECURITY: netfight on {channel} — applying \
         +bitch +botbitch +backup"
    );
    let key = StateDocument::channel_key(channel);
    let outcome = actor
        .mutate(Box::new(move |doc: &mut StateDocument| {
            if let Some(channel) = doc.channels.get_mut(&key) {
                channel.chanflags |= egregore_channels::flags::ChanFlags::BITCH
                    | egregore_channels::flags::ChanFlags::BOTBITCH
                    | egregore_channels::flags::ChanFlags::BACKUP;
            }
            Ok(None)
        }))
        .await;
    if let Err(reason) = outcome {
        eprintln!("egregore: fight lockdown mutation failed: {reason}");
    }
    let linked: Vec<String> = engine.linked.iter().cloned().collect();
    for nick in &linked {
        let _ = sender
            .send_to(
                nick,
                Frame::from_args(
                    "aw",
                    vec![format!("netfight on {channel} — lockdown applied")],
                ),
            )
            .await;
        maybe_start_full_sync(engine, actor, sender, nick).await;
    }
}

/// One web-initiated deploy: verify the artifact against the hub's
/// pinned release key (rejection aborts with nothing stored), store
/// it in the artifacts dir, and offer the framed transfer to every
/// eligible linked bot (update-hub flag + buildts comparison, or
/// force). Results go to the partyline console.
#[allow(clippy::too_many_arguments)]
async fn handle_deploy(
    actor: &Arc<state_actor::StateActor>,
    engine: &mut SyncEngine,
    release_key: &Option<egregore_updates::artifact::ReleaseKey>,
    artifacts_dir: &std::path::Path,
    obs: &Option<Arc<HubObs>>,
    deploy: egregore_web::mgmt::DeployJob,
) {
    let hub_log = |class: egregore_observability::classes::Class, line: &str| {
        if let Some(obs) = obs {
            obs.telemetry.log(class, "hub", line);
        }
    };
    let Some(key) = release_key else {
        eprintln!(
            "egregore: DEPLOY rejected — hub config has no release_key \
             pinned; cannot verify artifacts"
        );
        hub_log(
            egregore_observability::classes::Class::Errors,
            "DEPLOY rejected — hub config has no release_key pinned",
        );
        return;
    };
    if let Err(err) = key.verify(&deploy.artifact, &deploy.sig) {
        eprintln!(
            "egregore: SECURITY: DEPLOY rejected — artifact \
             verification failed ({err})"
        );
        hub_log(
            egregore_observability::classes::Class::Errors,
            &format!("SECURITY: DEPLOY rejected — artifact verification failed ({err})"),
        );
        return;
    }
    // Store the verified pair (best effort; deploys work without it).
    let file_name = format!("egregore-target-{}", deploy.version);
    if std::fs::create_dir_all(artifacts_dir).is_ok() {
        let _ = std::fs::write(artifacts_dir.join(&file_name), &deploy.artifact);
        let _ = std::fs::write(
            artifacts_dir.join(format!("{file_name}.sig")),
            deploy.sig.trim(),
        );
    }
    // Frame the transfer once; account the transfer bytes.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Some(obs) = obs {
        obs.traffic.record(
            egregore_observability::traffic::TrafficClass::Transfer,
            egregore_observability::traffic::Dir::Tx,
            deploy.artifact.len() as u64,
            now,
        );
        obs.metrics.incr("deploys_total", &[]);
        hub_log(
            egregore_observability::classes::Class::Files,
            &format!(
                "DEPLOY {} accepted ({} bytes, sig verified) — offering to the fleet",
                deploy.version,
                deploy.artifact.len()
            ),
        );
    }
    let Ok(wire) = egregore_updates::wire::frame(&deploy.sig, &deploy.artifact) else {
        eprintln!("egregore: DEPLOY framing failed (oversized artifact)");
        return;
    };
    // Eligible bots: linked + update-writer + update-hub flag.
    let snapshot = actor.snapshot();
    let candidates: Vec<String> = if deploy.target == "*" {
        engine.linked.iter().cloned().collect()
    } else {
        vec![deploy.target.clone()]
    };
    let mut offered = 0u32;
    let mut skipped = 0u32;
    for nick in &candidates {
        let update_hub = snapshot
            .user(nick)
            .map(|record| record.bot && record.flags & egregore_store::doc::Flags::UPDATEHUB != 0)
            .unwrap_or(false);
        let bot_buildts = engine.bot_buildts.get(nick).copied().unwrap_or(0);
        let eligible = egregore_updates::wire::should_offer(
            update_hub,
            bot_buildts,
            &deploy.version,
            deploy.force,
        );
        match engine.update_writers.get(nick) {
            Some(writer) if eligible => match writer.write(&wire).await {
                Ok(()) => {
                    offered = offered.saturating_add(1);
                    eprintln!(
                        "egregore: DEPLOY {} ({} bytes) → `{nick}`",
                        deploy.version,
                        deploy.artifact.len()
                    );
                }
                Err(err) => {
                    eprintln!("egregore: DEPLOY to `{nick}` failed: {err}");
                }
            },
            Some(_) => {
                skipped = skipped.saturating_add(1);
            }
            None => {
                eprintln!(
                    "egregore: DEPLOY skipped `{nick}` — no update \
                     subsystem channel"
                );
            }
        }
    }
    eprintln!(
        "egregore: DEPLOY {} complete — offered {offered}, \
         skipped-by-policy {skipped}",
        deploy.version
    );
}

/// Start a full sync for `nick` when both its sync writer and its
/// tandem link are present and it is not mid-resync.
async fn maybe_start_full_sync(
    engine: &mut SyncEngine,
    actor: &state_actor::StateActor,
    sender: &TandemHubSender,
    nick: &str,
) {
    if !engine.linked.contains(nick)
        || engine.syncing.contains_key(nick)
        || !engine.writers.contains_key(nick)
    {
        return;
    }
    let Some(writer) = engine.writers.get(nick) else {
        return;
    };
    let snapshot = actor.snapshot();
    let Ok(blob) = store_persist::serialize(&snapshot) else {
        eprintln!("egregore: cannot serialize state for `{nick}`'s sync");
        return;
    };
    let mut framed = Vec::new();
    frame_chunks(&blob, &mut framed);
    // In-stream sentinel first (sync-channel ordering), then the
    // tandem marker — the leaf swaps on whichever arrives later.
    frame_end(&mut framed);
    if let Err(err) = writer.write(&framed).await {
        eprintln!("egregore: full sync to `{nick}` failed: {err}");
        return;
    }
    let _ = sender.send_to(nick, Frame::new("s", &["!"])).await;
    engine
        .syncing
        .insert(nick.to_string(), ReplayJournal::new());
    eprintln!(
        "egregore: full state → `{nick}` ({} bytes, {} user(s))",
        blob.len(),
        snapshot.users.len()
    );
}

/// Fan one delta out: ready links get the frame directly; mid-resync
/// links get it journaled (flushed after readiness, 300 s TTL).
async fn fan_out_delta(engine: &mut SyncEngine, sender: &TandemHubSender, delta: ShareDelta) {
    let frame = Frame::from_args("s", delta.args());
    let ready: Vec<String> = engine
        .linked
        .iter()
        .filter(|nick| !engine.syncing.contains_key(*nick))
        .cloned()
        .collect();
    for nick in ready {
        let _ = sender.send_to(&nick, frame.clone()).await;
    }
    let now = tokio::time::Instant::now();
    for journal in engine.syncing.values_mut() {
        journal.expire(now);
        journal.push(delta.clone());
    }
}

/// Leaf-originated `s` frames: readiness reports (flush the journal)
/// and delegated mutations (own botset / OS info / laston only —
/// anything claiming another identity is refused and logged).
async fn handle_leaf_share(
    actor: &state_actor::StateActor,
    sender: &TandemHubSender,
    engine: &mut SyncEngine,
    from: &str,
    frame: Frame,
) {
    let sub = frame.arg(0).unwrap_or("");
    match sub {
        // Readiness: flush the replay journal.
        "rd" => {
            if let Some(mut journal) = engine.syncing.remove(from) {
                for delta in journal.flush() {
                    let _ = sender
                        .send_to(from, Frame::from_args("s", delta.args()))
                        .await;
                }
            }
        }
        // Delegated mutations: only the link's own record.
        "a" | "c" => match ShareDelta::parse(&frame.args) {
            Ok(delta) => {
                let handle = match &delta {
                    ShareDelta::SetEntry { handle, .. }
                    | ShareDelta::RecordEntry { handle, .. } => handle.clone(),
                    _ => {
                        eprintln!(
                            "egregore: link `{from}` sent non-delegatable \
                             `s {sub}` — refused"
                        );
                        return;
                    }
                };
                if handle != from {
                    eprintln!(
                        "egregore: SECURITY: link `{from}` tried a delegated \
                         mutation on `{handle}` — refused"
                    );
                    return;
                }
                let outcome = actor
                    .mutate(Box::new(move |doc: &mut StateDocument| {
                        delta.apply(doc);
                        Ok(Some(delta))
                    }))
                    .await;
                if let Err(reason) = outcome {
                    eprintln!("egregore: delegated mutation from `{from}` failed: {reason}");
                }
            }
            Err(err) => {
                eprintln!("egregore: link `{from}` sent a bad share frame: {err}");
            }
        },
        other => {
            eprintln!(
                "egregore: link `{from}` sent unsupported `s {other}` — \
                 leaves cannot mutate shared state"
            );
        }
    }
}

/// Ensure the master admin account exists (bootstrap or config
/// change): permanent owner `+an`, Argon2id password taken from the
/// config at creation time only — an existing account's stored
/// password wins (rotation is a deliberate account operation later).
fn ensure_master_admin(
    document: &mut StateDocument,
    cfg: &HubConfig,
) -> Result<(), Box<dyn Error>> {
    if document.user_by_email(&cfg.admin_email).is_some() {
        return Ok(());
    }
    let hash =
        match (&cfg.master_password, &cfg.master_password_hash) {
            (Some(plaintext), None) => egregore_core::crypto::hash_password(plaintext).map_err(
                |err| -> Box<dyn Error> { format!("cannot hash master_password: {err}").into() },
            )?,
            (None, Some(hash)) => hash.clone(),
            _ => {
                return Err("hub config needs exactly one of master_password / \
                 master_password_hash"
                    .into());
            }
        };
    let handle = doc::handle_from_email(&cfg.admin_email);
    let mut record = UserRecord {
        email: cfg.admin_email.to_ascii_lowercase(),
        handle: handle.clone(),
        flags: Flags::ADMIN
            | Flags::OWNER
            | Flags::MASTER
            | Flags::OP
            | Flags::PARTY
            | Flags::HUBA
            | Flags::CHUBA
            | Flags::PERMANENT,
        password_hash: Some(hash),
        ..Default::default()
    };
    record.add_nick(&handle);
    document.users.insert(handle.clone(), record);
    eprintln!(
        "egregore: bootstrapped master admin `{}` (handle `{handle}`)",
        cfg.admin_email
    );
    Ok(())
}

fn report_hub_event(event: &egregore_ssh::server::HubEvent) {
    use egregore_ssh::server::HubEvent;
    match event {
        HubEvent::LeafAuthenticated {
            user,
            handle,
            fingerprint,
        } => {
            eprintln!("egregore: leaf `{user}` (handle `{handle}`) linked ({fingerprint})");
        }
        HubEvent::AuthRejected {
            user,
            fingerprint,
            reason,
        } => {
            eprintln!(
                "egregore: AUTH REJECTED user `{user}` key {fingerprint}: \
                 {reason}"
            );
        }
        HubEvent::SessionDisplaced { user, reason } => {
            eprintln!("egregore: leaf `{user}` previous session dropped ({reason})");
        }
        HubEvent::SubsystemOpened { user, subsystem } => {
            eprintln!("egregore: leaf `{user}` opened {subsystem}");
        }
        HubEvent::SubsystemRefused { user, subsystem } => {
            eprintln!(
                "egregore: leaf `{user}` subsystem `{subsystem}` refused \
                 (not a botnet subsystem)"
            );
        }
        HubEvent::ChannelData {
            user,
            subsystem,
            bytes,
        } => {
            eprintln!(
                "egregore: leaf `{user}` {subsystem} data ({} bytes)",
                bytes.len()
            );
        }
        HubEvent::RequestRefused { user, kind } => {
            eprintln!("egregore: leaf `{user}` request `{kind}` refused (policy)");
        }
        HubEvent::LeafDisconnected { user } => {
            eprintln!("egregore: leaf `{user}` disconnected");
        }
        HubEvent::ConnectionError { detail } => {
            eprintln!("egregore: connection issue: {detail}");
        }
    }
}

fn report_hub_tandem_event(event: &HubTandemEvent) {
    match event {
        HubTandemEvent::BotUp { nick, version } => {
            let version = version
                .as_ref()
                .map(|(buildts, commit, _, _)| format!(" version {buildts}/{commit}"))
                .unwrap_or_default();
            eprintln!("egregore: bot `{nick}` is UP{version}");
        }
        HubTandemEvent::BotDown { nick, reason } => {
            eprintln!("egregore: bot `{nick}` is DOWN ({reason})");
        }
        HubTandemEvent::Displaced { nick } => {
            eprintln!("egregore: bot `{nick}` displaced by a newer session");
        }
        HubTandemEvent::Frame { from, frame } => {
            eprintln!("egregore: tandem frame from `{from}`: {}", frame.render());
        }
        HubTandemEvent::ImposterBlocked { link_nick, claimed } => {
            eprintln!(
                "egregore: SECURITY: link `{link_nick}` tried to speak as \
                 `{claimed}` — blocked"
            );
        }
        HubTandemEvent::HandshakeFailed { user, reason } => {
            eprintln!("egregore: link `{user}` failed the tandem handshake: {reason}");
        }
        HubTandemEvent::DroppedLine { nick, reason } => {
            eprintln!("egregore: link `{nick}` sent a bad line: {reason}");
        }
        HubTandemEvent::Rtt { nick, millis } => {
            eprintln!("egregore: bot `{nick}` RTT {millis}ms");
        }
    }
}

#[cfg(test)]
mod coordination_bridge_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;
    use egregore_channels::coordination::{ChannelView, CoordEvent, CoordInput};

    #[test]
    fn rc_command_parsing() {
        use RcCommand as R;
        assert_eq!(
            parse_rc("jump irc.example.net:6697"),
            R::Jump("irc.example.net:6697".into())
        );
        assert_eq!(
            parse_rc("server irc2.example.net"),
            R::Jump("irc2.example.net".into())
        );
        assert_eq!(parse_rc("jump"), R::Unknown("jump needs a server".into()));
        assert_eq!(parse_rc("release nick1"), R::Release("nick1".into()));
        assert_eq!(parse_rc("rn"), R::Release(String::new()));
        assert_eq!(parse_rc("who #lab"), R::Who("#lab".into()));
        assert_eq!(parse_rc("status"), R::Status);
        assert_eq!(parse_rc("away"), R::Away(String::new()));
        assert_eq!(
            parse_rc("away gone fishing"),
            R::Away("gone fishing".into())
        );
        assert_eq!(parse_rc("back"), R::Back);
        assert_eq!(parse_rc("say hello net"), R::Say("hello net".into()));
        assert_eq!(parse_rc("bogus x"), R::Unknown("bogus".into()));
    }

    #[test]
    fn coord_events_round_trip_through_frames() {
        // OpRequest.
        let event = CoordEvent::OpRequest {
            channel: "#lab".to_string(),
            view: ChannelView {
                network: "EFnet".to_string(),
                members: 42,
                probe: "bob!b@10.0.0.1".to_string(),
            },
        };
        let frame = encode_coord_event("me", &event).unwrap();
        assert_eq!(frame.render(), "gi o me #lab EFnet 42 bob!b@10.0.0.1");
        match decode_coord_frame("buddy", &frame) {
            Some(CoordInput::GiO {
                from,
                channel,
                view,
            }) => {
                assert_eq!(from, "me");
                assert_eq!(channel, "#lab");
                assert_eq!(view.members, 42);
            }
            other => panic!("bad decode: {other:?}"),
        }
        // Our own request echoed back is ignored.
        assert!(decode_coord_frame("me", &frame).is_none());

        // GetIn / KeyRelay / Killed / Deflag.
        let roundtrip = |event: CoordEvent, expect: CoordInput| {
            let frame = encode_coord_event("me", &event).unwrap();
            assert_eq!(decode_coord_frame("buddy", &frame).unwrap(), expect);
        };
        roundtrip(
            CoordEvent::GetIn {
                channel: "#lab".to_string(),
                userhost: "me!i@h".to_string(),
            },
            CoordInput::GiI {
                from: "me".to_string(),
                channel: "#lab".to_string(),
                userhost: "me!i@h".to_string(),
            },
        );
        roundtrip(
            CoordEvent::KeyRelay {
                channel: "#lab".to_string(),
                key: "sekrit".to_string(),
            },
            CoordInput::GiK {
                from: "me".to_string(),
                channel: "#lab".to_string(),
                key: "sekrit".to_string(),
            },
        );
        assert_eq!(
            encode_coord_event("me", &CoordEvent::Killed { nick: "b".into() })
                .unwrap()
                .render(),
            "kl b"
        );
        assert_eq!(
            encode_coord_event(
                "me",
                &CoordEvent::Deflag {
                    channel: "#lab".into(),
                    policy: "mdop".into()
                }
            )
            .unwrap()
            .render(),
            "df #lab mdop"
        );
    }

    #[test]
    fn mr_shares_round_trip_and_targeting() {
        let event = CoordEvent::MrShare {
            to: "buddy".to_string(),
            channel: "#lab".to_string(),
            line: "MODE #lab +oo v1 v2".to_string(),
        };
        let frame = encode_coord_event("me", &event).unwrap();
        assert_eq!(frame.render(), "mr m buddy #lab +oo v1 v2");
        // The addressee decodes the MODE line; everyone else ignores.
        assert_eq!(
            decode_coord_frame("buddy", &frame),
            Some(CoordInput::MrShare {
                line: "MODE #lab +oo v1 v2".to_string()
            })
        );
        assert!(decode_coord_frame("other", &frame).is_none());
    }

    #[test]
    fn kl_escalation_frame_decodes() {
        let frame = Frame::from_args("kl", vec!["!".to_string(), "3".to_string()]);
        assert_eq!(
            decode_coord_frame("me", &frame),
            Some(CoordInput::KlEscalated { dead: 3 })
        );
    }
}

#[cfg(test)]
mod storm_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn storm_trips_at_threshold_and_recovers() {
        let guard = StormGuard::new();
        // Below the threshold: no degrade, no alarm.
        for _ in 0..(STORM_N - 1) {
            assert!(!guard.record_restart());
        }
        assert!(!guard.degraded());
        // The Nth restart within the window trips the degrade (the
        // alarm fires exactly once).
        assert!(guard.record_restart());
        assert!(guard.degraded());
        assert!(!guard.record_restart(), "alarm must not refire");
        // A healthy-length session lifts the degrade and clears the
        // window: the next restart alone does not re-trip it.
        assert!(guard.note_healthy());
        assert!(!guard.degraded());
        assert!(!guard.record_restart());
    }

    #[test]
    fn healthy_sessions_do_not_accumulate() {
        let guard = StormGuard::new();
        for _ in 0..10 {
            assert!(!guard.record_restart());
            let _ = guard.note_healthy();
        }
        assert!(!guard.degraded(), "healthy spacing must never trip");
    }
}
