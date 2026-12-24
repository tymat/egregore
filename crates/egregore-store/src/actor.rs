//! The single-writer state actor (spec: "single-writer
//! concurrency"). One task owns the document exclusively; readers
//! get lock-free immutable snapshots via arc-swap; every successful
//! mutation publishes a snapshot, marks the document dirty, and
//! emits exactly one share delta. Persistence is debounced on change
//! (FEATURES §14) with a half-hourly forced save and a daily backup
//! at UTC midnight.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::doc::StateDocument;
use crate::persist;
use crate::share::ShareDelta;

/// Save this soon after a mutation (debounce).
pub const SAVE_DEBOUNCE: Duration = Duration::from_secs(5);

/// Force a save at least this often, dirty or not.
pub const FORCE_SAVE_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// How often to check for the UTC-day rollover (daily backup).
const DAY_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// A state mutation: applies to the document, returning the delta to
/// share with leaves — or a rejection reason (document unchanged).
pub type Mutation =
    Box<dyn FnOnce(&mut StateDocument) -> Result<Option<ShareDelta>, String> + Send>;

enum ActorCmd {
    Mutate(Mutation, oneshot::Sender<Result<(), String>>),
    Save(oneshot::Sender<Result<(), persist::PersistError>>),
    Backup(oneshot::Sender<Result<PathBuf, persist::PersistError>>),
    Shutdown(oneshot::Sender<Result<(), persist::PersistError>>),
}

/// Running state-actor handle.
pub struct StateActor {
    snapshot: Arc<ArcSwap<StateDocument>>,
    cmd: mpsc::Sender<ActorCmd>,
    core: JoinHandle<()>,
}

impl StateActor {
    /// The current immutable snapshot (lock-free).
    pub fn snapshot(&self) -> Arc<StateDocument> {
        self.snapshot.load_full()
    }

    /// Apply a mutation. On success the snapshot was published, the
    /// delta emitted, and persistence scheduled.
    pub async fn mutate(&self, mutation: Mutation) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        if self.cmd.send(ActorCmd::Mutate(mutation, tx)).await.is_err() {
            return Err("state actor is stopped".to_string());
        }
        match rx.await {
            Ok(result) => result,
            Err(_) => Err("state actor is stopped".to_string()),
        }
    }

    /// Force an immediate save.
    pub async fn save(&self) -> Result<(), persist::PersistError> {
        let (tx, rx) = oneshot::channel();
        if self.cmd.send(ActorCmd::Save(tx)).await.is_err() {
            return Err(persist::PersistError::Io {
                path: "<state actor stopped>".to_string(),
                source: std::io::Error::other("actor stopped"),
            });
        }
        match rx.await {
            Ok(result) => result,
            Err(_) => Err(persist::PersistError::Io {
                path: "<state actor stopped>".to_string(),
                source: std::io::Error::other("actor stopped"),
            }),
        }
    }

    /// Force an immediate daily-style backup with today's tag.
    pub async fn backup(&self) -> Result<PathBuf, persist::PersistError> {
        let (tx, rx) = oneshot::channel();
        if self.cmd.send(ActorCmd::Backup(tx)).await.is_err() {
            return Err(persist::PersistError::Io {
                path: "<state actor stopped>".to_string(),
                source: std::io::Error::other("actor stopped"),
            });
        }
        match rx.await {
            Ok(result) => result,
            Err(_) => Err(persist::PersistError::Io {
                path: "<state actor stopped>".to_string(),
                source: std::io::Error::other("actor stopped"),
            }),
        }
    }

    /// Final save and stop.
    pub async fn shutdown(self) -> Result<(), persist::PersistError> {
        let StateActor {
            snapshot: _,
            cmd,
            core,
        } = self;
        let (tx, rx) = oneshot::channel();
        let sent = cmd.send(ActorCmd::Shutdown(tx)).await.is_ok();
        let result = match rx.await {
            Ok(result) => result,
            Err(_) => Err(persist::PersistError::Io {
                path: "<state actor stopped>".to_string(),
                source: std::io::Error::other("actor stopped"),
            }),
        };
        let _ = sent;
        let _ = core.await;
        result
    }
}

/// Spawn the state actor. `deltas` receives one message per
/// successful mutation (the sync engine fans them out with the
/// per-leaf replay journal).
pub fn run_actor(
    document: StateDocument,
    path: PathBuf,
    key: [u8; 32],
    deltas: mpsc::Sender<ShareDelta>,
) -> StateActor {
    let snapshot = Arc::new(ArcSwap::from_pointee(document.clone()));
    let (cmd_tx, cmd_rx) = mpsc::channel::<ActorCmd>(64);
    let published = Arc::clone(&snapshot);
    let core = tokio::spawn(core_task(document, path, key, published, deltas, cmd_rx));
    StateActor {
        snapshot,
        cmd: cmd_tx,
        core,
    }
}

async fn core_task(
    mut document: StateDocument,
    path: PathBuf,
    key: [u8; 32],
    published: Arc<ArcSwap<StateDocument>>,
    deltas: mpsc::Sender<ShareDelta>,
    mut cmd: mpsc::Receiver<ActorCmd>,
) {
    let mut dirty = false;
    let mut last_save = tokio::time::Instant::now();
    let mut day_tag = utc_day(now_unix());
    let mut debounce = tokio::time::interval(SAVE_DEBOUNCE);
    debounce.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    debounce.tick().await;
    let mut day_check = tokio::time::interval(DAY_CHECK_INTERVAL);
    day_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    day_check.tick().await;
    loop {
        tokio::select! {
            maybe = cmd.recv() => {
                let Some(message) = maybe else { break };
                match message {
                    ActorCmd::Mutate(mutation, reply) => {
                        // Apply on the live document; on rejection the
                        // caller's intent failed — the document must be
                        // untouched, so work on a clone and swap in only
                        // on success.
                        let mut next = document.clone();
                        match mutation(&mut next) {
                            Ok(delta) => {
                                document = next;
                                published.store(Arc::new(document.clone()));
                                dirty = true;
                                // Audit-only mutations (login records,
                                // sweeps) carry no share delta.
                                if let Some(delta) = delta {
                                    let _ = deltas.send(delta).await;
                                }
                                let _ = reply.send(Ok(()));
                            }
                            Err(reason) => {
                                let _ = reply.send(Err(reason));
                            }
                        }
                    }
                    ActorCmd::Save(reply) => {
                        let _ = reply.send(do_save(&path, &document, &key));
                        dirty = false;
                        last_save = tokio::time::Instant::now();
                    }
                    ActorCmd::Backup(reply) => {
                        let _ = reply.send(run_backup(&path, &key));
                    }
                    ActorCmd::Shutdown(reply) => {
                        let result = if dirty {
                            do_save(&path, &document, &key)
                        } else {
                            Ok(())
                        };
                        let _ = reply.send(result);
                        break;
                    }
                }
            }
            _ = debounce.tick() => {
                if dirty || last_save.elapsed() >= FORCE_SAVE_INTERVAL {
                    if let Err(err) = do_save(&path, &document, &key) {
                        // Loud but never fatal: the actor keeps
                        // serving reads and mutations; the next tick
                        // retries.
                        eprintln!("egregore: state save failed: {err}");
                    } else {
                        dirty = false;
                        last_save = tokio::time::Instant::now();
                    }
                }
            }
            _ = day_check.tick() => {
                let today = utc_day(now_unix());
                if today != day_tag {
                    day_tag = today;
                    if let Err(err) = run_backup(&path, &key) {
                        eprintln!("egregore: daily state backup failed: {err}");
                    }
                }
            }
        }
    }
}

fn do_save(
    path: &std::path::Path,
    document: &StateDocument,
    key: &[u8; 32],
) -> Result<(), persist::PersistError> {
    persist::save(path, document, key)
}

fn run_backup(path: &std::path::Path, _key: &[u8; 32]) -> Result<PathBuf, persist::PersistError> {
    // Only meaningful when a state file exists (nothing to copy
    // otherwise).
    if !path.exists() {
        return Ok(path.to_path_buf());
    }
    let tag = date_tag(now_unix());
    persist::daily_backup(path, &tag)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|dur| dur.as_secs())
        .unwrap_or(0)
}

/// Whole UTC days since the epoch (floor division).
fn utc_day(unix: u64) -> u64 {
    unix.div_euclid(86_400)
}

/// `YYYYMMDD` (UTC) for backup names.
fn date_tag(unix: u64) -> String {
    // Civil-from-days (Howard Hinnant's algorithm), unsigned with
    // saturating/euclid ops per the no-panic gates. Every value is
    // non-negative for any realistic timestamp.
    let z = utc_day(unix).saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z % 146_097;
    let yoe = doe
        .saturating_sub(doe.div_euclid(1460))
        .saturating_add(doe.div_euclid(36524))
        .saturating_sub(doe.div_euclid(146_096))
        .div_euclid(365);
    let base = yoe
        .saturating_mul(365)
        .saturating_add(yoe.div_euclid(4))
        .saturating_sub(yoe.div_euclid(100));
    let doy = doe.saturating_sub(base);
    let mp = doy.saturating_mul(5).saturating_add(2).div_euclid(153);
    let d = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2).div_euclid(5))
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let y = yoe
        .saturating_add(era.saturating_mul(400))
        .saturating_add(u64::from(m <= 2));
    format!("{y:04}{m:02}{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::Flags;

    fn key() -> [u8; 32] {
        *crate::crypto::derive_key("actor-tests")
    }

    fn add_user_mutation(handle: &str) -> Mutation {
        let handle = handle.to_string();
        Box::new(move |doc: &mut StateDocument| {
            if doc.users.contains_key(&handle) {
                return Err(format!("handle `{handle}` already exists"));
            }
            doc.users.insert(
                handle.clone(),
                crate::doc::UserRecord {
                    email: format!("{handle}@example.net"),
                    handle: handle.clone(),
                    flags: Flags::OP,
                    ..Default::default()
                },
            );
            Ok(Some(ShareDelta::NewUser {
                bot: false,
                handle,
                hostmask: String::new(),
                password: String::new(),
                flags: "m".to_string(),
            }))
        })
    }

    #[tokio::test(start_paused = true)]
    async fn mutate_publishes_emits_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        let (deltas_tx, mut deltas_rx) = mpsc::channel(16);
        let actor = run_actor(StateDocument::empty(), path.clone(), key(), deltas_tx);

        actor.mutate(add_user_mutation("rewound")).await.unwrap();
        assert!(
            actor.snapshot().user("rewound").is_some(),
            "snapshot published"
        );
        let delta = deltas_rx.recv().await.expect("delta emitted");
        assert!(matches!(delta, ShareDelta::NewUser { ref handle, .. } if handle == "rewound"));

        // Rejected mutation: no snapshot change, no delta.
        let rejected = actor.mutate(add_user_mutation("rewound")).await;
        assert!(rejected.is_err());
        assert_eq!(actor.snapshot().users.len(), 1);

        // Debounced persist lands on disk (paused time fast-forwards).
        tokio::time::sleep(SAVE_DEBOUNCE * 2).await;
        let report = persist::load_with_fallback(&path, &key()).unwrap();
        assert!(report.document.user("rewound").is_some(), "persisted");
        let _ = actor.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_flushes_dirty_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        let (deltas_tx, _deltas_rx) = mpsc::channel(16);
        let actor = run_actor(StateDocument::empty(), path.clone(), key(), deltas_tx);
        actor.mutate(add_user_mutation("soothed")).await.unwrap();
        // Shutdown immediately — before the debounce fires.
        actor.shutdown().await.unwrap();
        let report = persist::load_with_fallback(&path, &key()).unwrap();
        assert!(
            report.document.user("soothed").is_some(),
            "dirty state flushed"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn backup_creates_dated_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        let (deltas_tx, _deltas_rx) = mpsc::channel(16);
        let actor = run_actor(StateDocument::empty(), path.clone(), key(), deltas_tx);
        actor.save().await.unwrap();
        let backup = actor.backup().await.unwrap();
        assert!(backup.exists());
        assert!(
            backup
                .file_name()
                .map(|name| name.to_string_lossy().starts_with("state-"))
                .unwrap_or(false),
            "dated name: {}",
            backup.display()
        );
        let _ = actor.shutdown().await;
    }

    #[test]
    fn date_tags_are_civil_dates() {
        assert_eq!(date_tag(0), "19700101");
        // 2026-12-23 is day 20480 + ... verify a known anchor instead:
        // 2000-03-01 (leap-year boundary) = unix 951868800.
        assert_eq!(date_tag(951_868_800), "20000301");
        // 2024-02-29 = unix 1709164800.
        assert_eq!(date_tag(1_709_164_800), "20240229");
    }
}
