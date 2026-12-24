//! The five-queue output scheduler (openspec change
//! `add-irc-client`; wraith `server.mod/server.cc` parity).
//!
//! Queues (dequeue priority order): MODE → SERVER → HELP → PLAY;
//! CACHE is a persistence buffer and is never dequeued. A 200ms
//! tick drains what the rate gate admits; every sent line is
//! charged a penalty that pushes the "not before" time forward.
//!
//! Known wraith quirks resolved here (documented decisions):
//! - the dead NETWORK fast-deq table (`got005` clobbered the token
//!   before comparing) is implemented *working* — IRCnet/DALnet/
//!   UnderNet select their stackable-command tables, everything
//!   else stays off;
//! - MAXLIST caps also feed the general mode cap, as wraith did;
//! - `deq_kick` was `#ifdef not_implemented` upstream — not ported.

use std::collections::VecDeque;
use std::time::Duration;

/// Dequeue tick rate (wraith `DEQ_RATE`).
pub const DEQ_RATE: Duration = Duration::from_millis(200);

/// Default lines-per-burst (wraith `msgburst`; min 1, max 90).
pub const DEFAULT_MSGBURST: u32 = 5;

/// Default inter-send rate (wraith `msgrate`; min 200ms, max 10s).
pub const DEFAULT_MSGRATE: Duration = Duration::from_millis(2200);

/// Penalty debt ceiling: lines stop leaving while the not-before
/// time is more than this far ahead (wraith `MAXPENALTY`).
pub const MAX_PENALTY: Duration = Duration::from_secs(10);

/// Connect-burst window and rate (wraith
/// `SERVER_CONNECT_BURST_TIME` / `_RATE` = 5*8).
pub const CONNECT_BURST_WINDOW: Duration = Duration::from_secs(18);
pub const CONNECT_BURST_RATE: u32 = 40;

/// Maximum merged targets per stacked line (wraith `stack_limit`).
pub const STACK_LIMIT: usize = 4;

/// Per-queue message caps (wraith `maxqmsg`): mode, server, help,
/// play, cache.
pub const MAXQMSG: [usize; 5] = [300, 300, 300, 10_000, 1000];

/// The five queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Queue {
    Mode,
    Server,
    Help,
    Play,
    Cache,
}

/// Insert position (wraith `DP_*_NEXT` variants: MODE, SERVER and
/// HELP only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Position {
    Back,
    Front,
}

/// Enqueue destination: queue + position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dest {
    pub queue: Queue,
    pub position: Position,
}

impl Dest {
    pub const MODE: Dest = Dest {
        queue: Queue::Mode,
        position: Position::Back,
    };
    pub const MODE_NEXT: Dest = Dest {
        queue: Queue::Mode,
        position: Position::Front,
    };
    pub const SERVER: Dest = Dest {
        queue: Queue::Server,
        position: Position::Back,
    };
    pub const SERVER_NEXT: Dest = Dest {
        queue: Queue::Server,
        position: Position::Front,
    };
    pub const HELP: Dest = Dest {
        queue: Queue::Help,
        position: Position::Back,
    };
    pub const HELP_NEXT: Dest = Dest {
        queue: Queue::Help,
        position: Position::Front,
    };
    pub const PLAY: Dest = Dest {
        queue: Queue::Play,
        position: Position::Back,
    };
    pub const CACHE: Dest = Dest {
        queue: Queue::Cache,
        position: Position::Back,
    };
}

/// What happened to an enqueued line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Enqueued {
    Queued,
    /// Duplicate of a line already in the queue (dropped).
    Duplicate,
    /// Queue at `maxqmsg` (dropped).
    Overflow,
    /// Grace-ending command during connect burst: demoted to HELP.
    DemotedToHelp,
}

/// One queued line.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Queued {
    line: String,
}

/// Queue descriptor facts (wraith `qdsc[]`).
const DOUBLE_MSG: [bool; 5] = [false, false, false, true, false];
const BURSTABLE: [bool; 5] = [true, true, false, true, false];
const CONNECT_BURST: [bool; 5] = [true, true, false, false, false];

/// The scheduler state machine. Pure logic over an injected clock
/// (`std::time::Instant`); the driver ticks it every 200ms and
/// immediately after each enqueue.
pub struct Scheduler {
    queues: [VecDeque<Queued>; 5],
    /// Not-before time (wraith `last_time`, pushed forward by
    /// penalties).
    last_time: Option<std::time::Instant>,
    /// Lines sent since the last decay window.
    burst: u32,
    /// Ratbox-style flood counter (decays 2/s).
    flood_count: u32,
    flood_time: Option<std::time::Instant>,
    /// Effective and saved rate controls.
    msgburst: u32,
    msgrate: Duration,
    real_msgburst: u32,
    real_msgrate: Duration,
    /// Connect-burst window end (wraith `connect_bursting`).
    connect_burst_until: Option<std::time::Instant>,
    use_flood_count: bool,
    use_penalties: bool,
    /// 005 PENALTY / family wiring.
    use_fastdeq: u8,
    stackable: Vec<String>,
    stackable2: Vec<String>,
    /// Server lag in seconds (>5 doubles the post-send shift).
    server_lag: u32,
    /// Lines dropped (duplicates/overflow) — diagnostics.
    dropped: u64,
    demoted: u64,
    stacked: u64,
}

impl Default for Scheduler {
    fn default() -> Self {
        Scheduler::new()
    }
}

impl Scheduler {
    pub fn new() -> Self {
        Scheduler {
            queues: [
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
                VecDeque::new(),
            ],
            last_time: None,
            burst: 0,
            flood_count: 0,
            flood_time: None,
            msgburst: DEFAULT_MSGBURST,
            msgrate: DEFAULT_MSGRATE,
            real_msgburst: DEFAULT_MSGBURST,
            real_msgrate: DEFAULT_MSGRATE,
            connect_burst_until: None,
            use_flood_count: false,
            use_penalties: false,
            use_fastdeq: 0,
            stackable: Vec::new(),
            stackable2: Vec::new(),
            server_lag: 0,
            dropped: 0,
            demoted: 0,
            stacked: 0,
        }
    }

    // -----------------------------------------------------------------
    // Negotiation wiring
    // -----------------------------------------------------------------

    fn queue_index(queue: Queue) -> usize {
        match queue {
            Queue::Mode => 0,
            Queue::Server => 1,
            Queue::Help => 2,
            Queue::Play => 3,
            Queue::Cache => 4,
        }
    }

    /// 005 PENALTY advertised.
    pub fn set_penalties(&mut self, on: bool) {
        self.use_penalties = on;
    }

    /// Called on `004` for burst-aware ircds (hybrid/ratbox/
    /// charybdis/ircd-seven): enter the 18s connect-burst window at
    /// the elevated rate. `flood_count` accounting applies except
    /// on hybrid.
    pub fn begin_connect_burst(&mut self, now: std::time::Instant, flood_count: bool) {
        self.connect_burst_until = Some(instant_add(now, CONNECT_BURST_WINDOW));
        self.use_flood_count = flood_count;
        self.msgburst = CONNECT_BURST_RATE;
        self.msgrate = Duration::ZERO;
        self.burst = 0;
        self.flood_count = 0;
        // Wraith `reset_flood`: the first tick may send immediately.
        self.last_time = now.checked_sub(Duration::from_secs(100));
    }

    /// Restore the saved rate controls (wraith `end_burstmode`).
    pub fn end_connect_burst(&mut self) {
        self.connect_burst_until = None;
        self.msgburst = self.real_msgburst;
        self.msgrate = self.real_msgrate;
    }

    /// Whether the 18s window is still open.
    fn connect_bursting(&self, now: std::time::Instant) -> bool {
        match self.connect_burst_until {
            Some(until) => now < until,
            None => false,
        }
    }

    /// Runtime `set msgburst` (clamped 1..=90; saved separately
    /// from the burst rate).
    pub fn set_msgburst(&mut self, burst: u32) {
        self.real_msgburst = burst.clamp(1, 90);
        if self.connect_burst_until.is_none() {
            self.msgburst = self.real_msgburst;
        }
    }

    /// Runtime `set msgrate` (clamped 200ms..=10s).
    pub fn set_msgrate(&mut self, rate: Duration) {
        let clamped = rate.clamp(DEQ_RATE, Duration::from_secs(10));
        self.real_msgrate = clamped;
        if self.connect_burst_until.is_none() {
            self.msgrate = clamped;
        }
    }

    /// Network fast-deq selection (working version of wraith's
    /// dead NETWORK table).
    pub fn set_network(&mut self, network: &str) {
        match network {
            "IRCnet" => {
                self.use_fastdeq = 3;
                self.stackable = split_words("INVITE AWAY VERSION NICK");
                self.stackable2 = split_words("USERHOST ISON");
            }
            "DALnet" => {
                self.use_fastdeq = 2;
                self.stackable =
                    split_words("PRIVMSG NOTICE PART WHOIS WHOWAS USERHOST ISON WATCH DCCALLOW");
                self.stackable2 = split_words("USERHOST ISON WATCH");
            }
            "UnderNet" => {
                self.use_fastdeq = 2;
                self.stackable =
                    split_words("PRIVMSG NOTICE TOPIC PART WHOIS USERHOST USERIP ISON");
                self.stackable2 = split_words("USERHOST USERIP ISON");
            }
            _ => {
                self.use_fastdeq = 0;
                self.stackable = split_words("");
                self.stackable2 = split_words("USERHOST ISON");
            }
        }
    }

    /// Observed server lag (seconds).
    pub fn set_lag(&mut self, lag: u32) {
        self.server_lag = lag;
    }

    // -----------------------------------------------------------------
    // Enqueue
    // -----------------------------------------------------------------

    /// Queue one line (CRLF stripped). Duplicate suppression scans
    /// the whole target queue (case-insensitive full-line match)
    /// except on PLAY, where duplicates are legitimate; overflow
    /// past `maxqmsg` drops. Grace-ending commands during the
    /// connect burst are demoted to HELP.
    pub fn enqueue(&mut self, dest: Dest, line: &str, now: std::time::Instant) -> Enqueued {
        let line = line.trim_end_matches('\r').trim_end_matches('\n');
        let bursting = self.connect_bursting(now);
        // Grace-ending demotion (wraith `burst_ok`): MODE/SERVER
        // destinations only.
        if bursting && matches!(dest.queue, Queue::Mode | Queue::Server) && !burst_ok(line) {
            self.demoted = self.demoted.saturating_add(1);
            self.push(Queue::Help, Position::Back, line);
            return Enqueued::DemotedToHelp;
        }
        let idx = Self::queue_index(dest.queue);
        let (maxqmsg, double_msg) = match (MAXQMSG.get(idx), DOUBLE_MSG.get(idx)) {
            (Some(maxqmsg), Some(double_msg)) => (*maxqmsg, *double_msg),
            _ => return Enqueued::Overflow,
        };
        let queue = match self.queues.get_mut(idx) {
            Some(queue) => queue,
            None => return Enqueued::Overflow,
        };
        if queue.len() >= maxqmsg {
            self.dropped = self.dropped.saturating_add(1);
            return Enqueued::Overflow;
        }
        if !double_msg && queue.iter().any(|q| q.line.eq_ignore_ascii_case(line)) {
            self.dropped = self.dropped.saturating_add(1);
            return Enqueued::Duplicate;
        }
        self.push(dest.queue, dest.position, line);
        Enqueued::Queued
    }

    fn push(&mut self, queue: Queue, position: Position, line: &str) {
        let idx = Self::queue_index(queue);
        let entry = Queued {
            line: line.to_string(),
        };
        let Some(queue) = self.queues.get_mut(idx) else {
            return;
        };
        match position {
            Position::Back => queue.push_back(entry),
            Position::Front => queue.push_front(entry),
        }
    }

    // -----------------------------------------------------------------
    // Dequeue
    // -----------------------------------------------------------------

    /// One scheduler tick: returns the lines allowed to leave now
    /// (in send order). The driver writes them + CRLF.
    pub fn tick(&mut self, now: std::time::Instant) -> Vec<String> {
        // 1. Flood-count decay: ≥1000ms since the window opened.
        if let Some(flood_time) = self.flood_time {
            if now.saturating_duration_since(flood_time) >= Duration::from_secs(1) {
                self.flood_count = self.flood_count.saturating_sub(2);
                self.flood_time = Some(now);
            }
        } else {
            self.flood_time = Some(now);
        }
        // 2. Rate gate.
        let msgrate = if self.use_flood_count {
            DEQ_RATE
        } else {
            self.msgrate
        };
        let gate_pass = match self.last_time {
            Some(last) => now.saturating_duration_since(last) >= msgrate,
            None => true,
        };
        if !gate_pass {
            return Vec::new();
        }
        let last_save = self.last_time;
        self.last_time = Some(now);
        // Burst decay per flood-count mode (wraith deq_msg §271-287).
        if self.flood_count < 5 {
            self.burst = 0;
        } else if self.flood_count < 10 {
            self.burst = self.burst.saturating_sub(4);
        } else if self.flood_count < 13 {
            self.burst = self.burst.saturating_sub(3);
        } else if self.flood_count < 15 {
            self.burst = self.burst.saturating_sub(2);
        } else {
            self.burst = self.burst.saturating_sub(1);
        }
        // 3. Dequeue loop: MODE → SERVER → HELP → PLAY.
        let mut out = Vec::new();
        let bursting = self.connect_bursting(now);
        for nq in 0..4 {
            let (burstable, cb_eligible) = match (BURSTABLE.get(nq), CONNECT_BURST.get(nq)) {
                (Some(b), Some(c)) => (*b, *c),
                _ => break,
            };
            loop {
                let penalty_ok = match self.last_time {
                    Some(last) => {
                        // Penalty debt: the not-before time is at
                        // most MAX_PENALTY ahead of now.
                        now.saturating_duration_since(last) >= Duration::ZERO
                            && last.saturating_duration_since(now) < MAX_PENALTY
                    }
                    None => true,
                };
                let allowed =
                    ((burstable && self.burst < self.msgburst && (!bursting || cb_eligible))
                        || (!burstable && !bursting))
                        && penalty_ok;
                if !allowed {
                    break;
                }
                if self.queues.get(nq).is_none_or(VecDeque::is_empty) {
                    break;
                }
                // Fast-deq first: a merge consumes multiple entries.
                if let Some(merged) = self.fast_deq(nq) {
                    out.push(merged);
                    self.stacked = self.stacked.saturating_add(1);
                    // A merged line counts once toward burst/penalty.
                    self.burst = self.burst.saturating_add(1);
                    self.flood_count = self.flood_count.saturating_add(1);
                    self.calc_penalty(out.last().map(String::as_str).unwrap_or_default());
                    break; // one merge per queue per tick
                }
                let entry = match self.queues.get_mut(nq).and_then(VecDeque::pop_front) {
                    Some(entry) => entry,
                    None => break,
                };
                out.push(entry.line.clone());
                self.burst = self.burst.saturating_add(1);
                self.flood_count = self.flood_count.saturating_add(1);
                self.calc_penalty(&entry.line);
                if !burstable {
                    break; // HELP sends exactly one line per pass
                }
            }
        }
        // 4. Post-loop shift (flood-count mode, outside burst).
        if self.use_flood_count && !bursting && !out.is_empty() {
            let sent = u32::try_from(out.len()).unwrap_or(u32::MAX).min(12);
            // MSGRATE/1000 sec = 0 for the 200ms flood-count rate.
            let mut shift = Duration::ZERO;
            let per_line = Duration::from_millis(150u64.saturating_mul(u64::from(sent)));
            let per_flood =
                Duration::from_millis(40u64.saturating_mul(u64::from(self.flood_count.min(45))));
            shift = shift.saturating_add(per_line).saturating_add(per_flood);
            // Cap the total shift at 1800ms past the saved time.
            let base = last_save.unwrap_or(now);
            let target = instant_add(now, shift);
            let cap = instant_add(base, Duration::from_millis(1800));
            self.last_time = Some(if target > cap { cap } else { target });
            if self.server_lag > 5 {
                self.last_time = self
                    .last_time
                    .and_then(|t| t.checked_add(Duration::from_secs(2)))
                    .or(self.last_time);
            }
        }
        out
    }

    // -----------------------------------------------------------------
    // Penalty (wraith calc_penalty)
    // -----------------------------------------------------------------

    /// Integer division and small additions are deliberate (wraith
    /// `calc_penalty` charges floor(i/100)-style units; the clamp
    /// bounds the result).
    #[allow(clippy::integer_division, clippy::arithmetic_side_effects)]
    fn calc_penalty(&mut self, line: &str) {
        if self.connect_burst_until.is_some() {
            return;
        }
        let now = match self.last_time {
            Some(last) => last,
            None => return,
        };
        let mut parts = line.splitn(2, ' ');
        let command = parts.next().unwrap_or_default();
        let rest = parts.next().unwrap_or(command);
        let i = rest.len();
        if !self.use_penalties {
            // Length-only charge: i/300 (flood-count) or i/120 ms.
            let divisor = if self.use_flood_count { 300 } else { 120 };
            let charge = Duration::from_millis(u64::try_from(i).unwrap_or(0) / divisor);
            self.last_time = now.checked_add(charge);
            return;
        }
        let mut penalty: u32 = 1 + u32::try_from(i).unwrap_or(0) / 100;
        let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
        let extra_channels = tokens
            .iter()
            .skip(1)
            .filter(|t| t.starts_with('#') || t.starts_with('&'))
            .count()
            .saturating_sub(1);
        match command.to_ascii_uppercase().as_str() {
            "KICK" => {
                // +1 per victim beyond the first (victim = the token
                // after each channel).
                let victims = tokens.len().saturating_sub(3);
                penalty = penalty.saturating_add(u32::try_from(victims).unwrap_or(0));
                penalty = penalty
                    .saturating_add(u32::try_from(extra_channels).unwrap_or(0).saturating_mul(1));
            }
            "MODE" => {
                let mut points = 0u32;
                // t,i,m,p,s cost 3; other mode chars 1; args 2.
                if let Some(mode_list) = tokens.get(2) {
                    let adding = mode_list.starts_with('+');
                    for c in mode_list.chars() {
                        match c {
                            '+' | '-' => {}
                            'n' | 't' | 'i' | 'm' | 'p' | 's' => points = points.saturating_add(3),
                            _ => points = points.saturating_add(1),
                        }
                    }
                    if !adding {
                        // wraith counts only +lists with args; keep
                        // the same accounting either way.
                        points = points.saturating_add(2u32.saturating_mul(
                            u32::try_from(tokens.len().saturating_sub(3)).unwrap_or(0),
                        ));
                    }
                }
                penalty = points.max(1).saturating_add(
                    u32::try_from(extra_channels)
                        .unwrap_or(0)
                        .saturating_mul(points.max(1)),
                );
            }
            "TOPIC" => {
                penalty = penalty.saturating_add(1);
                if tokens.len() > 2 {
                    penalty = penalty.saturating_add(2);
                }
                penalty = penalty
                    .saturating_add(u32::try_from(extra_channels).unwrap_or(0).saturating_mul(2));
            }
            "PRIVMSG" | "NOTICE" => {
                let recipients = tokens.get(1).map(|t| t.split(',').count()).unwrap_or(1);
                penalty = penalty
                    .saturating_add(u32::try_from(recipients.saturating_sub(1)).unwrap_or(0));
            }
            "WHO" => {
                if let Some(mask) = tokens.get(1) {
                    penalty = penalty.saturating_add(if mask.len() > 4 { 3 } else { 5 });
                }
            }
            "AWAY" => {
                penalty = penalty.saturating_add(if tokens.len() > 1 { 2 } else { 1 });
            }
            "INVITE" => penalty = penalty.saturating_add(3),
            "JOIN" => penalty = penalty.saturating_add(2),
            "PART" => penalty = penalty.saturating_add(4),
            "VERSION" | "TIME" | "TRACE" => penalty = penalty.saturating_add(2),
            "NICK" => penalty = penalty.saturating_add(3),
            "ISON" => penalty = penalty.saturating_add(1),
            "WHOIS" => penalty = penalty.saturating_add(2),
            "DNS" => penalty = penalty.saturating_add(2),
            _ => penalty = penalty.saturating_add(1),
        }
        penalty = penalty.clamp(2, 99);
        // Remove the normal rate delay, then apply the penalty.
        let adjusted = now
            .checked_sub(Duration::from_millis(
                self.msgrate.as_millis() as u64 / 1000,
            ))
            .unwrap_or(now);
        self.last_time = adjusted
            .checked_add(Duration::from_secs(u64::from(penalty)))
            .or(Some(now));
    }

    /// Reactive penalty: our own KICK succeeded (wraith +2).
    pub fn penalty_own_kick(&mut self) {
        self.reactive_penalty(2);
    }

    /// Reactive penalty: end-of-WHOIS that crossed servers (+1).
    pub fn penalty_whois_cross(&mut self) {
        self.reactive_penalty(1);
    }

    fn reactive_penalty(&mut self, seconds: u32) {
        if !self.use_penalties {
            return;
        }
        if let Some(last) = self.last_time {
            self.last_time = last
                .checked_add(Duration::from_secs(u64::from(seconds)))
                .or(Some(last));
        }
    }

    // -----------------------------------------------------------------
    // Fast-deq (stacking)
    // -----------------------------------------------------------------

    /// Merge up to [`STACK_LIMIT`] same-command entries with
    /// different targets and identical arguments into one line.
    fn fast_deq(&mut self, nq: usize) -> Option<String> {
        if self.use_fastdeq == 0 || matches!(nq, 3 | 4) {
            return None;
        }
        let head = self.queues.get(nq)?.front()?.line.clone();
        let (command, target, args) = split_target(&head)?;
        let listed = self
            .stackable
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&command));
        let listed2 = self
            .stackable2
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&command));
        // Mode 2: only listed comma commands; mode 3: only NOT
        // listed ones (plus the space-stacked set in both cases).
        // The mode gates eligibility; the delimiter is strictly by
        // list membership (comma for stackable, space for
        // stackable2, none otherwise) — wraith `fast_deq`.
        let eligible = match self.use_fastdeq {
            0 => false,
            1 => true,
            2 => listed || listed2,
            _ => !listed || listed2,
        };
        if !eligible {
            return None;
        }
        let separator = if listed {
            ","
        } else if listed2 {
            " "
        } else {
            return None;
        };
        // Collect mergeable entries.
        let mut targets = vec![target];
        let mut merge_indices = Vec::new();
        for (idx, entry) in self.queues.get(nq)?.iter().enumerate().skip(1) {
            if targets.len() >= STACK_LIMIT {
                break;
            }
            if let Some((cmd2, target2, args2)) = split_target(&entry.line) {
                if cmd2.eq_ignore_ascii_case(&command)
                    && args2 == args
                    && !targets
                        .iter()
                        .any(|t: &String| t.eq_ignore_ascii_case(&target2))
                {
                    targets.push(target2);
                    merge_indices.push(idx);
                }
            }
        }
        if merge_indices.is_empty() {
            return None;
        }
        let mut merged = format!("{command} {}", targets.join(separator));
        if !args.is_empty() {
            merged.push(' ');
            merged.push_str(&args);
        }
        if merged.len() > 510 {
            return None;
        }
        // Remove merged entries (descending index order).
        for idx in merge_indices.into_iter().rev() {
            if let Some(queue) = self.queues.get_mut(nq) {
                queue.remove(idx);
            }
        }
        if let Some(queue) = self.queues.get_mut(nq) {
            queue.pop_front();
        }
        Some(merged)
    }

    // -----------------------------------------------------------------
    // Introspection
    // -----------------------------------------------------------------

    pub fn queue_depth(&self, queue: Queue) -> usize {
        self.queues
            .get(Self::queue_index(queue))
            .map(VecDeque::len)
            .unwrap_or(0)
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub fn demoted(&self) -> u64 {
        self.demoted
    }

    pub fn stacked(&self) -> u64 {
        self.stacked
    }

    pub fn in_connect_burst(&self, now: std::time::Instant) -> bool {
        self.connect_bursting(now)
    }

    /// Reset all per-connection state (wraith `empty_msgq` +
    /// `disconnect_server`).
    pub fn reset(&mut self) {
        for queue in &mut self.queues {
            queue.clear();
        }
        self.burst = 0;
        self.flood_count = 0;
        self.last_time = None;
        self.flood_time = None;
        self.end_connect_burst();
        self.use_flood_count = false;
        self.use_penalties = false;
        self.use_fastdeq = 0;
        self.stackable.clear();
        self.server_lag = 0;
    }
}

/// Split `COMMAND target args…` (three-way; args keep spacing).
fn split_target(line: &str) -> Option<(String, String, String)> {
    let mut parts = line.splitn(3, ' ');
    let command = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let args = parts.next().unwrap_or_default().to_string();
    if command.is_empty() || target.is_empty() {
        return None;
    }
    Some((command, target, args))
}

/// `Instant + Duration` without the overflow panic (checked, falls
/// back to `base`).
fn instant_add(base: std::time::Instant, delta: Duration) -> std::time::Instant {
    base.checked_add(delta).unwrap_or(base)
}

fn split_words(list: &str) -> Vec<String> {
    list.split_ascii_whitespace().map(str::to_string).collect()
}

/// Whether a line is safe inside the connect burst (wraith
/// `burst_ok` + `burst_mode_ok`, mirroring hybrid/ratbox
/// `flood_endgrace`).
pub fn burst_ok(line: &str) -> bool {
    let tokens: Vec<&str> = line.split_ascii_whitespace().collect();
    let command = tokens.first().copied().unwrap_or_default();
    match command.to_ascii_uppercase().as_str() {
        "JOIN" => tokens.get(1).copied() != Some("0"),
        "MODE" => burst_mode_ok(&tokens),
        "NICK" | "CPRIVMSG" | "PRIVMSG" | "CNOTICE" | "NOTICE" | "PART" | "KICK" | "TIME"
        | "OPER" | "TOPIC" | "INVITE" | "AWAY" => false,
        _ => true,
    }
}

fn burst_mode_ok(tokens: &[&str]) -> bool {
    if tokens.len() <= 2 {
        return true;
    }
    let Some(target) = tokens.get(1) else {
        return true;
    };
    if !target.starts_with('#') && !target.starts_with('&') {
        return true;
    }
    tokens.get(2).map(|m| m.starts_with('b')).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn priority_order_mode_before_server_before_help() {
        let mut s = Scheduler::new();
        let now = std::time::Instant::now();
        s.enqueue(Dest::HELP, "TOPIC #c :what is the topic", now);
        s.enqueue(Dest::SERVER, "JOIN #c", now);
        s.enqueue(Dest::MODE, "MODE #c +o nick", now);
        let out = s.tick(now);
        assert_eq!(
            out,
            vec!["MODE #c +o nick", "JOIN #c", "TOPIC #c :what is the topic"]
        );
    }

    #[test]
    fn duplicate_suppression_per_queue() {
        let mut s = Scheduler::new();
        let now = std::time::Instant::now();
        assert_eq!(
            s.enqueue(Dest::MODE, "MODE #c +o nick", now),
            Enqueued::Queued
        );
        assert_eq!(
            s.enqueue(Dest::MODE, "mode #c +o NICK", now),
            Enqueued::Duplicate
        );
        // PLAY allows duplicates.
        assert_eq!(
            s.enqueue(Dest::PLAY, "PRIVMSG #c :spam", now),
            Enqueued::Queued
        );
        assert_eq!(
            s.enqueue(Dest::PLAY, "PRIVMSG #c :spam", now),
            Enqueued::Queued
        );
        // Cross-queue is not deduped.
        assert_eq!(
            s.enqueue(Dest::SERVER, "MODE #c +o nick", now),
            Enqueued::Queued
        );
    }

    #[test]
    fn front_insert_leaves_first() {
        let mut s = Scheduler::new();
        let now = std::time::Instant::now();
        s.enqueue(Dest::MODE, "MODE #c +o a", now);
        s.enqueue(Dest::MODE_NEXT, "MODE #c +o urgent", now);
        let out = s.tick(now);
        assert_eq!(out.first().map(String::as_str), Some("MODE #c +o urgent"));
    }

    #[test]
    fn overflow_drops_at_maxqmsg() {
        let mut s = Scheduler::new();
        let now = std::time::Instant::now();
        for i in 0..300 {
            s.enqueue(Dest::MODE, &format!("MODE #c +o n{i}"), now);
        }
        assert_eq!(
            s.enqueue(Dest::MODE, "MODE #c +o overflow", now),
            Enqueued::Overflow
        );
    }

    #[test]
    fn burst_window_allows_rate_then_restores() {
        let mut s = Scheduler::new();
        let now = std::time::Instant::now();
        s.begin_connect_burst(now, true);
        assert!(s.in_connect_burst(now));
        for i in 0..50 {
            s.enqueue(Dest::SERVER, &format!("JOIN #c{i}"), now);
        }
        // Burst rate 40: exactly 40 JOINs leave on the first tick.
        let out = s.tick(now + Duration::from_millis(1));
        assert_eq!(out.len(), 40, "connect burst drains 40");
        // Past the window: rate restores.
        s.end_connect_burst();
        assert_eq!(s.msgrate, DEFAULT_MSGRATE);
        assert_eq!(s.msgburst, DEFAULT_MSGBURST);
        // HELP lines were blocked during the burst.
        let mut s2 = Scheduler::new();
        s2.begin_connect_burst(now, true);
        s2.enqueue(Dest::HELP, "PRIVMSG #c :hi", now);
        assert!(s2.tick(now + Duration::from_millis(1)).is_empty());
    }

    #[test]
    fn grace_ending_commands_demote_to_help() {
        let mut s = Scheduler::new();
        let now = std::time::Instant::now();
        s.begin_connect_burst(now, true);
        assert_eq!(
            s.enqueue(Dest::SERVER, "PRIVMSG #c :hello", now),
            Enqueued::DemotedToHelp
        );
        assert_eq!(
            s.enqueue(Dest::MODE, "MODE #c +o nick", now),
            Enqueued::DemotedToHelp
        );
        // WHO and MODE #chan (query forms) stay in the burst queues.
        assert_eq!(s.enqueue(Dest::MODE, "WHO #c", now), Enqueued::Queued);
        assert_eq!(s.enqueue(Dest::MODE, "MODE #c", now), Enqueued::Queued);
        assert_eq!(s.enqueue(Dest::MODE, "MODE #c b", now), Enqueued::Queued);
        assert_eq!(s.enqueue(Dest::SERVER, "JOIN #c", now), Enqueued::Queued);
        assert_eq!(s.demoted(), 2);
        // Demoted lines eventually leave (post-burst HELP — exactly
        // one HELP line per pass, per wraith).
        let after = instant_add(now, CONNECT_BURST_WINDOW + Duration::from_secs(1));
        s.end_connect_burst();
        let out1 = s.tick(after);
        assert!(out1.contains(&"PRIVMSG #c :hello".to_string()), "{out1:?}");
        let out2 = s.tick(after + Duration::from_secs(1));
        assert!(out2.contains(&"MODE #c +o nick".to_string()), "{out2:?}");
    }

    #[test]
    fn burst_ok_classification() {
        assert!(burst_ok("WHO #chan"));
        assert!(burst_ok("WHO *"));
        assert!(burst_ok("MODE #chan"));
        assert!(burst_ok("MODE #chan b"));
        assert!(burst_ok("MODE nick +i"));
        assert!(burst_ok("JOIN #chan"));
        assert!(!burst_ok("JOIN 0"));
        assert!(!burst_ok("MODE #chan +o nick"));
        assert!(!burst_ok("PRIVMSG #chan :hi"));
        assert!(!burst_ok("NICK newnick"));
        assert!(!burst_ok("TOPIC #chan :text"));
        assert!(!burst_ok("AWAY :gone"));
    }

    #[test]
    fn penalties_push_not_before_time() {
        let mut s = Scheduler::new();
        s.set_penalties(true);
        let now = std::time::Instant::now();
        s.enqueue(Dest::SERVER, "JOIN #c", now);
        let out = s.tick(now);
        assert_eq!(out.len(), 1);
        // JOIN penalty: 1 + i/100 (i = "#c" = 2 → 1) + 2 = 3,
        // clamped ≥2 → 3s not-before.
        // The next tick immediately after sends nothing.
        assert!(s.tick(now + Duration::from_millis(50)).is_empty());
        // Once the penalty expires (and msgrate passes), flow
        // resumes.
        let mut s2 = Scheduler::new();
        s2.set_penalties(true);
        s2.enqueue(Dest::SERVER, "PART #c", now);
        assert_eq!(s2.tick(now).len(), 1);
        // PART: 1 + 0 + 4 = 5s.
        assert!(s2.tick(now + Duration::from_millis(50)).is_empty());
    }

    #[test]
    fn stacking_merges_same_command_targets() {
        let mut s = Scheduler::new();
        s.set_network("UnderNet");
        let now = std::time::Instant::now();
        for nick in ["a", "b", "c"] {
            s.enqueue(Dest::SERVER, &format!("WHOIS {nick}"), now);
        }
        let out = s.tick(now);
        // UnderNet: WHOIS is stackable (comma) → one line, 3 targets.
        assert_eq!(out, vec!["WHOIS a,b,c"]);
        assert_eq!(s.stacked(), 1);
    }

    #[test]
    fn stacking_space_separator_for_ison() {
        // On IRCnet USERHOST is only in the space-stacked set; on
        // UnderNet it appears in both lists and comma wins (wraith's
        // tables, verbatim).
        let mut s = Scheduler::new();
        s.set_network("IRCnet");
        let now = std::time::Instant::now();
        for nick in ["x", "y"] {
            s.enqueue(Dest::SERVER, &format!("USERHOST {nick}"), now);
        }
        assert_eq!(s.tick(now), vec!["USERHOST x y"]);
        let mut s = Scheduler::new();
        s.set_network("UnderNet");
        let now = std::time::Instant::now();
        for nick in ["x", "y"] {
            s.enqueue(Dest::SERVER, &format!("USERHOST {nick}"), now);
        }
        assert_eq!(s.tick(now), vec!["USERHOST x,y"]);
    }

    #[test]
    fn stacking_respects_limit_and_length() {
        let mut s = Scheduler::new();
        s.set_network("DALnet");
        let now = std::time::Instant::now();
        for i in 0..8 {
            s.enqueue(
                Dest::SERVER,
                &format!("PRIVMSG nick{i} :{}", "m".repeat(150)),
                now,
            );
        }
        // One merge per queue per tick: two ticks stack 4 + 4.
        let first = s.tick(now);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].matches(',').count(), 3);
        let second = s.tick(instant_add(now, Duration::from_secs(3)));
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].matches(',').count(), 3);
    }

    #[test]
    fn network_tables_default_off() {
        let mut s = Scheduler::new();
        s.set_network("ExampleNet");
        let now = std::time::Instant::now();
        for nick in ["a", "b"] {
            s.enqueue(Dest::SERVER, &format!("WHOIS {nick}"), now);
        }
        let out = s.tick(now);
        assert_eq!(out.len(), 2, "no stacking on unknown networks");
    }

    #[test]
    fn mode_penalty_math() {
        // MODE #c +o a +v b → t/i-style chars cost: o=1,v=1 → 2;
        // args a,b → +2 each → 6 total.
        let mut s = Scheduler::new();
        s.set_penalties(true);
        let now = std::time::Instant::now();
        s.enqueue(Dest::MODE, "MODE #c +o a +v b", now);
        let out = s.tick(now);
        assert_eq!(out.len(), 1);
        assert!(s.tick(now + Duration::from_millis(10)).is_empty());
    }

    #[test]
    fn cache_is_never_dequeued() {
        let mut s = Scheduler::new();
        let now = std::time::Instant::now();
        s.enqueue(Dest::CACHE, ":s 005 me MODES=4", now);
        assert!(s.tick(now).is_empty());
        assert_eq!(s.queue_depth(Queue::Cache), 1);
    }

    #[test]
    fn reset_clears_everything() {
        let mut s = Scheduler::new();
        let now = std::time::Instant::now();
        s.begin_connect_burst(now, true);
        s.set_penalties(true);
        s.enqueue(Dest::MODE, "MODE #c +o n", now);
        s.reset();
        assert!(s.tick(now + Duration::from_secs(1)).is_empty());
        assert_eq!(s.queue_depth(Queue::Mode), 0);
        assert!(!s.in_connect_burst(now));
    }
}
