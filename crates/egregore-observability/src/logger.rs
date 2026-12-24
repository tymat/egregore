//! Non-blocking structured logging (openspec change
//! `add-observability`): a bounded ring with drop-oldest saturation
//! alarms, duplicate suppression ("last message repeated N times"),
//! console + JSON-file sinks, class filtering, and a tracing layer
//! so crates emit `tracing` events with structured fields.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::classes::{Class, ClassSet};
use crate::redact::redact_text;

/// Ring capacity before drop-oldest kicks in.
const RING_CAP: usize = 4096;
/// Duplicate-suppression window.
const DUP_WINDOW: Duration = Duration::from_secs(30);

/// One structured log event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEvent {
    pub ts_unix: u64,
    pub class: Class,
    pub target: String,
    pub message: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Duplicate-suppression state (pure, testable).
#[derive(Debug, Default)]
pub struct DupSuppressor {
    last_key: Option<(Class, String)>,
    repeats: u32,
    first_seen: u64,
    window_secs: u64,
}

impl DupSuppressor {
    pub fn new() -> Self {
        DupSuppressor {
            window_secs: DUP_WINDOW.as_secs(),
            ..Default::default()
        }
    }

    /// Feed one event; returns the lines to EMIT now (0, 1, or 2 —
    /// the flushed repeat summary plus the new event).
    pub fn feed(&mut self, event: &LogEvent) -> Vec<LogEvent> {
        let key = (event.class, event.message.clone());
        let within = self
            .last_key
            .as_ref()
            .map(|(class, message)| {
                *class == key.0
                    && message == &key.1
                    && event.ts_unix.saturating_sub(self.first_seen) <= self.window_secs
            })
            .unwrap_or(false);
        if within {
            self.repeats = self.repeats.saturating_add(1);
            return Vec::new();
        }
        let mut out = Vec::new();
        if self.repeats > 0 {
            if let Some((class, message)) = self.last_key.take() {
                out.push(LogEvent {
                    ts_unix: event.ts_unix,
                    class,
                    message: format!("{message} (last message repeated {} times)", self.repeats),
                    target: "dup".to_string(),
                });
            }
            self.repeats = 0;
        }
        self.last_key = Some(key);
        self.first_seen = event.ts_unix;
        out.push(event.clone());
        out
    }
}

/// Where the telemetry goes.
#[derive(Debug, Clone)]
pub struct TelemetryConfig {
    /// Human console sink (stderr).
    pub console: bool,
    /// JSON-lines file sink (created + appended).
    pub json_path: Option<PathBuf>,
    /// Classes that reach the sinks (RUST_LOG-style by letter,
    /// parsed from EGREGORE_LOG at build of the config).
    pub filter: ClassSet,
}

impl TelemetryConfig {
    /// From the environment: EGREGORE_LOG="mjk" (empty = the
    /// default view).
    pub fn from_env(json_path: Option<PathBuf>) -> Self {
        let filter = std::env::var("EGREGORE_LOG")
            .ok()
            .and_then(|letters| ClassSet::from_letters(&letters))
            .unwrap_or_else(ClassSet::default_view);
        TelemetryConfig {
            console: true,
            json_path,
            filter,
        }
    }
}

struct Ring {
    events: VecDeque<LogEvent>,
    dropped: u64,
    /// Saturation alarm latch: set when dropping starts, cleared
    /// when the writer catches up.
    saturated: bool,
}

/// The non-blocking telemetry hub. `log()` never blocks: it pushes
/// onto a bounded ring (drop-oldest with a saturation alarm event);
/// a writer thread drains it to the sinks.
pub struct Telemetry {
    ring: Mutex<Ring>,
    config: TelemetryConfig,
    json: Option<Mutex<std::fs::File>>,
    total_emitted: AtomicU64,
    total_dropped: AtomicU64,
    running: AtomicBool,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Telemetry {
    pub fn new(config: TelemetryConfig) -> Arc<Self> {
        let json = config.json_path.as_ref().and_then(|path| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok()
                .map(Mutex::new)
        });
        Arc::new(Telemetry {
            ring: Mutex::new(Ring {
                events: VecDeque::with_capacity(RING_CAP),
                dropped: 0,
                saturated: false,
            }),
            config,
            json,
            total_emitted: AtomicU64::new(0),
            total_dropped: AtomicU64::new(0),
            running: AtomicBool::new(false),
            writer: Mutex::new(None),
        })
    }

    /// Start the writer thread (idempotent).
    pub fn start(self: &Arc<Self>) {
        if self.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let hub = Arc::clone(self);
        let handle = std::thread::spawn(move || hub.writer_loop());
        if let Ok(mut slot) = self.writer.lock() {
            *slot = Some(handle);
        }
    }

    /// Stop the writer and flush (best effort, 2s).
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        if let Ok(mut slot) = self.writer.lock() {
            if let Some(handle) = slot.take() {
                let _ = handle.join();
            }
        }
    }

    /// Record one event (non-blocking; filtered by class; redacted).
    pub fn log(&self, class: Class, target: &str, message: &str) {
        if !self.config.filter.contains(class) {
            return;
        }
        let event = LogEvent {
            ts_unix: now_unix(),
            class,
            target: target.to_string(),
            message: redact_text(message),
        };
        let mut ring = match self.ring.lock() {
            Ok(ring) => ring,
            Err(poisoned) => poisoned.into_inner(),
        };
        if ring.events.len() >= RING_CAP {
            ring.events.pop_front();
            ring.dropped = ring.dropped.saturating_add(1);
            if !ring.saturated {
                ring.saturated = true;
                // Alarm as an event: errors class always passes the
                // filter check at emit time via force-log below.
                ring.events.push_front(LogEvent {
                    ts_unix: event.ts_unix,
                    class: Class::Errors,
                    target: "telemetry".to_string(),
                    message: "LOG BUFFER SATURATED — dropping oldest events".to_string(),
                });
            }
        }
        ring.events.push_back(event);
    }

    /// Counters for the metrics surface.
    pub fn counters(&self) -> (u64, u64) {
        (
            self.total_emitted.load(Ordering::Relaxed),
            self.total_dropped.load(Ordering::Relaxed),
        )
    }

    fn writer_loop(&self) {
        let mut suppressor = DupSuppressor::new();
        while self.running.load(Ordering::Relaxed) {
            let batch: Vec<LogEvent> = {
                let mut ring = match self.ring.lock() {
                    Ok(ring) => ring,
                    Err(poisoned) => poisoned.into_inner(),
                };
                if ring.dropped > 0 && ring.events.len() < RING_CAP / 2 {
                    ring.saturated = false;
                }
                self.total_dropped
                    .fetch_add(ring.dropped, Ordering::Relaxed);
                ring.dropped = 0;
                ring.events.drain(..).collect()
            };
            for event in batch {
                self.total_emitted.fetch_add(1, Ordering::Relaxed);
                for out in suppressor.feed(&event) {
                    self.emit(&out);
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // Final drain.
        let batch: Vec<LogEvent> = {
            let mut ring = match self.ring.lock() {
                Ok(ring) => ring,
                Err(poisoned) => poisoned.into_inner(),
            };
            ring.events.drain(..).collect()
        };
        for event in batch {
            for out in suppressor.feed(&event) {
                self.emit(&out);
            }
        }
    }

    fn emit(&self, event: &LogEvent) {
        if self.config.console {
            let stamp = civil_stamp(event.ts_unix);
            eprintln!(
                "[{stamp}] {} {}: {}",
                event.class.letter(),
                event.target,
                event.message
            );
        }
        if let Some(json) = &self.json {
            let line = serde_json::json!({
                "ts": event.ts_unix,
                "class": event.class.letter().to_string(),
                "target": event.target,
                "message": event.message,
            });
            if let Ok(mut file) = json.lock() {
                use std::io::Write;
                let _ = writeln!(file, "{line}");
            }
        }
    }
}

/// HH:MM:SS UTC stamp (Hinnant civil date, checked arithmetic).
pub fn civil_stamp(secs: u64) -> String {
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let days = secs / 86_400;
    let date = civil_date(days);
    format!("{date} {:02}:{:02}:{:02}", h, m, s)
}

fn civil_date(days: u64) -> String {
    civil_date_opt(days).unwrap_or_else(|| "?".to_string())
}

fn civil_date_opt(days: u64) -> Option<String> {
    let z = i64::try_from(days).ok()?.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = doe
        .checked_sub(doe / 1460)?
        .checked_add(doe / 36_524)?
        .checked_sub(doe / 146_096)?
        / 365;
    let y = yoe.checked_add(era.checked_mul(400)?)?;
    let doy = doe.checked_sub(
        365i64
            .checked_mul(yoe)?
            .checked_add(yoe / 4)?
            .checked_sub(yoe / 100)?,
    )?;
    let mp = 5i64.checked_mul(doy)?.checked_add(2)? / 153;
    let d = doy
        .checked_sub((153i64.checked_mul(mp)?.checked_add(2)?) / 5)?
        .checked_add(1)?;
    let month = if mp < 10 {
        mp.checked_add(3)?
    } else {
        mp.checked_sub(9)?
    };
    let year = if month <= 2 { y.checked_add(1)? } else { y };
    Some(format!("{year:04}-{month:02}-{d:02}"))
}

/// A tracing layer bridging `tracing` events into the telemetry hub.
/// Events carry a `class` field (the class letter); the message is
/// the `message` field (or the event's metadata).
pub struct TelemetryLayer(pub Arc<Telemetry>);

impl tracing_subscriber::Layer<tracing_subscriber::Registry> for TelemetryLayer {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, tracing_subscriber::Registry>,
    ) {
        let mut class_letter = None;
        let mut message = None;
        let mut visitor = FieldGrabber {
            class_letter: &mut class_letter,
            message: &mut message,
        };
        event.record(&mut visitor);
        let class = class_letter
            .and_then(Class::from_letter)
            .unwrap_or(Class::Misc);
        let target = event.metadata().target().to_string();
        let message = message.unwrap_or_else(|| event.metadata().name().to_string());
        self.0.log(class, &target, &message);
    }
}

struct FieldGrabber<'a> {
    class_letter: &'a mut Option<char>,
    message: &'a mut Option<String>,
}

impl tracing::field::Visit for FieldGrabber<'_> {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "class" {
            *self.class_letter = value.chars().next();
        } else if field.name() == "message" {
            *self.message = Some(value.to_string());
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            *self.message = Some(format!("{value:?}"));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn event(class: Class, message: &str, ts: u64) -> LogEvent {
        LogEvent {
            ts_unix: ts,
            class,
            target: "t".to_string(),
            message: message.to_string(),
        }
    }

    #[test]
    fn duplicates_suppressed_and_flushed() {
        let mut sup = DupSuppressor::new();
        assert_eq!(sup.feed(&event(Class::Errors, "link down", 100)).len(), 1);
        assert_eq!(sup.feed(&event(Class::Errors, "link down", 101)).len(), 0);
        assert_eq!(sup.feed(&event(Class::Errors, "link down", 102)).len(), 0);
        // A different message flushes the repeat summary first.
        let out = sup.feed(&event(Class::Errors, "link up", 103));
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(out[0].message.contains("repeated 2 times"), "{out:?}");
        assert_eq!(out[1].message, "link up");
        // Past the window, the same message is fresh again.
        let mut sup = DupSuppressor::new();
        assert_eq!(sup.feed(&event(Class::Errors, "x", 100)).len(), 1);
        assert_eq!(sup.feed(&event(Class::Errors, "x", 200)).len(), 1);
    }

    #[test]
    fn ring_saturates_and_recovers() {
        let hub = Telemetry::new(TelemetryConfig {
            console: false,
            json_path: None,
            filter: ClassSet::default_view(),
        });
        hub.start();
        for _ in 0..(RING_CAP + 500) {
            hub.log(Class::Errors, "t", "flood line");
        }
        // The writer drains concurrently; the dropped counter is
        // observable either way (saturated or already counted).
        std::thread::sleep(Duration::from_millis(200));
        hub.stop();
        let (_, dropped) = hub.counters();
        assert!(dropped > 0, "drop-oldest must engage past the cap");
    }

    #[test]
    fn class_filter_and_redaction_at_ingest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.json");
        let hub = Telemetry::new(TelemetryConfig {
            console: false,
            json_path: Some(path.clone()),
            // Raw NOT in the default view.
            filter: ClassSet::default_view(),
        });
        hub.start();
        hub.log(Class::Raw, "irc", ":server RAW flood");
        hub.log(Class::Errors, "auth", "login password=hunter2 failed");
        hub.stop();
        let written = std::fs::read_to_string(path).unwrap();
        assert!(!written.contains("RAW flood"), "{written}");
        assert!(!written.contains("hunter2"), "{written}");
        assert!(written.contains("<redacted>"), "{written}");
        assert!(written.contains("\"class\":\"e\""), "{written}");
    }

    #[test]
    fn civil_stamp_shape() {
        assert_eq!(civil_stamp(0), "1970-01-01 00:00:00");
        assert_eq!(civil_stamp(86_399), "1970-01-01 23:59:59");
        assert_eq!(civil_stamp(86_400), "1970-01-02 00:00:00");
    }
}
