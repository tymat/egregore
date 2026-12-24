//! Persistence (docs/ARCHITECTURE.md §9.2, FEATURES §14): atomic
//! writes (temp + fsync + rename), `~` previous-generation backup,
//! daily timestamped rotation, and a fallback load chain that never
//! exits and never silently loses the newest readable generation.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{self, SealError};
use crate::doc::{migrate, StateDocument};

/// How many daily backups to retain.
pub const DAILY_BACKUPS_KEPT: usize = 7;

/// Persistence failures, reported upward as alarms — never panics.
#[derive(Debug, Error)]
pub enum PersistError {
    #[error("cannot serialize state: {0}")]
    Serialize(String),
    #[error("cannot encrypt state: {0}")]
    Seal(#[from] SealError),
    #[error("I/O error on `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("state decode failed on `{path}`: {detail}")]
    Decode { path: String, detail: String },
    #[error("no readable state file found")]
    NoState,
}

/// The outcome of a [`load_with_fallback`] run: what loaded, from
/// where, and which problems were hit on the way (all reported as
/// alarms, none fatal).
#[derive(Debug)]
pub struct LoadReport {
    pub document: StateDocument,
    /// File the document came from.
    pub source: PathBuf,
    /// Non-fatal problems encountered while trying newer candidates.
    pub alarms: Vec<String>,
    /// True when no previous state existed at all (fresh install).
    pub fresh: bool,
}

/// Serialize the document (postcard: compact, versioned via the
/// authenticated envelope header).
pub fn serialize(doc: &StateDocument) -> Result<Vec<u8>, PersistError> {
    postcard::to_allocvec(doc).map_err(|err| PersistError::Serialize(err.to_string()))
}

/// Deserialize state bytes. A total function over untrusted input:
/// any corruption is an `Err`, never a panic (fuzz-covered).
pub fn deserialize(bytes: &[u8]) -> Result<StateDocument, PersistError> {
    postcard::from_bytes(bytes)
        .map_err(|err| PersistError::Decode {
            path: "<memory>".to_string(),
            detail: err.to_string(),
        })
        .and_then(|mut doc: StateDocument| {
            migrate(&mut doc).map_err(|detail| PersistError::Decode {
                path: "<memory>".to_string(),
                detail,
            })?;
            Ok(doc)
        })
}

/// Atomically persist `sealed` bytes to `path`: write the temp file,
/// fsync it, rotate the old generation to `path~`, rename into place,
/// fsync the directory. A crash at any point leaves either the old or
/// the new complete file — never a torn one.
pub fn save_atomic(path: &Path, sealed: &[u8]) -> Result<(), PersistError> {
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    if let Some(dir) = dir {
        std::fs::create_dir_all(dir).map_err(|source| PersistError::Io {
            path: dir.display().to_string(),
            source,
        })?;
    }
    let tmp = sibling(path, ".tmp");
    // Best-effort cleanup of a stale temp file from an earlier crash.
    let _ = std::fs::remove_file(&tmp);
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&tmp).map_err(|source| PersistError::Io {
            path: tmp.display().to_string(),
            source,
        })?;
        file.write_all(sealed)
            .and_then(|_| file.flush())
            .and_then(|_| file.sync_all())
            .map_err(|source| PersistError::Io {
                path: tmp.display().to_string(),
                source,
            })?;
    }
    // Rotate the previous generation to `~` (wraith userfile~ parity).
    if path.exists() {
        let backup = sibling(path, "~");
        let _ = std::fs::remove_file(&backup);
        std::fs::rename(path, &backup).map_err(|source| PersistError::Io {
            path: backup.display().to_string(),
            source,
        })?;
    }
    std::fs::rename(&tmp, path).map_err(|source| PersistError::Io {
        path: path.display().to_string(),
        source,
    })?;
    if let Some(dir) = dir {
        let _ = sync_dir(dir);
    }
    Ok(())
}

/// Seal and persist in one step.
pub fn save(path: &Path, doc: &StateDocument, key: &[u8; 32]) -> Result<(), PersistError> {
    let bytes = serialize(doc)?;
    let sealed = crypto::seal(&bytes, doc.schema_version, key)?;
    save_atomic(path, &sealed)
}

/// The `~` previous-generation path for a state file.
pub fn tilde_backup(path: &Path) -> PathBuf {
    sibling(path, "~")
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state.eg".to_string());
    name.push_str(suffix);
    path.with_file_name(name)
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    // Opening a directory as a File and fsyncing it is the standard
    // way to make a rename durable on unix; a no-op elsewhere.
    #[cfg(unix)]
    {
        let file = std::fs::File::open(dir)?;
        file.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Daily backup: copy the current state file to
/// `<dir>/backups/state-YYYYMMDD.eg` and rotate to the newest
/// [`DAILY_BACKUPS_KEPT`]. Returns the backup path on success.
pub fn daily_backup(path: &Path, date_tag: &str) -> Result<PathBuf, PersistError> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let backup_dir = dir.join("backups");
    std::fs::create_dir_all(&backup_dir).map_err(|source| PersistError::Io {
        path: backup_dir.display().to_string(),
        source,
    })?;
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_string());
    let backup = backup_dir.join(format!("{stem}-{date_tag}.eg"));
    std::fs::copy(path, &backup).map_err(|source| PersistError::Io {
        path: backup.display().to_string(),
        source,
    })?;
    rotate_backups(&backup_dir, &stem)?;
    Ok(backup)
}

fn rotate_backups(backup_dir: &Path, stem: &str) -> Result<(), PersistError> {
    let prefix = format!("{stem}-");
    let mut dated: Vec<PathBuf> = std::fs::read_dir(backup_dir)
        .map_err(|source| PersistError::Io {
            path: backup_dir.display().to_string(),
            source,
        })?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .map(|name| {
                    name.to_string_lossy().starts_with(&prefix)
                        && name.to_string_lossy().ends_with(".eg")
                })
                .unwrap_or(false)
        })
        .collect();
    dated.sort(); // date tags sort lexicographically.
    while dated.len() > DAILY_BACKUPS_KEPT {
        let oldest = dated.remove(0);
        let _ = std::fs::remove_file(&oldest);
    }
    Ok(())
}

/// Newest daily backup for a state path, if any.
pub fn newest_daily_backup(path: &Path) -> Option<PathBuf> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_string());
    let prefix = format!("{stem}-");
    let mut dated: Vec<PathBuf> = std::fs::read_dir(dir.join("backups"))
        .ok()?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .map(|name| {
                    name.to_string_lossy().starts_with(&prefix)
                        && name.to_string_lossy().ends_with(".eg")
                })
                .unwrap_or(false)
        })
        .collect();
    dated.sort();
    dated.pop()
}

/// The load chain: `path` → `path~` → newest daily backup. Every
/// candidate that exists but fails to open/decrypt/decode produces an
/// alarm; the first readable candidate wins. A state file that exists
/// but is unwritable readable-none-everywhere is a hard error for the
/// caller to surface (the hub then starts from an empty document —
/// see `load_or_empty`); it never panics or exits.
pub fn load_with_fallback(path: &Path, key: &[u8; 32]) -> Result<LoadReport, PersistError> {
    let mut alarms = Vec::new();
    let mut candidates: Vec<(PathBuf, bool)> = Vec::new(); // (path, is_primary)
    candidates.push((path.to_path_buf(), true));
    let tilde = tilde_backup(path);
    if tilde.exists() {
        candidates.push((tilde, false));
    }
    if let Some(daily) = newest_daily_backup(path) {
        candidates.push((daily, false));
    }
    let mut saw_any = false;
    for (candidate, primary) in candidates {
        if !candidate.exists() {
            continue;
        }
        saw_any = true;
        match load_one(&candidate, key) {
            Ok(document) => {
                return Ok(LoadReport {
                    document,
                    source: candidate,
                    alarms,
                    fresh: false,
                });
            }
            Err(err) => {
                let severity = if primary { "ERROR" } else { "warning" };
                alarms.push(format!(
                    "[{severity}] state file `{}` unusable: {err}",
                    candidate.display()
                ));
            }
        }
    }
    if saw_any {
        Err(PersistError::NoState)
    } else {
        Ok(LoadReport {
            document: StateDocument::empty(),
            source: path.to_path_buf(),
            alarms,
            fresh: true,
        })
    }
}

/// Like [`load_with_fallback`], but a total failure degrades to an
/// empty document (fresh bootstrap) with alarms instead of an error —
/// the resilience policy for a hub that must come up.
pub fn load_or_empty(path: &Path, key: &[u8; 32]) -> LoadReport {
    match load_with_fallback(path, key) {
        Ok(report) => report,
        Err(err) => LoadReport {
            document: StateDocument::empty(),
            source: path.to_path_buf(),
            alarms: vec![format!(
                "[ERROR] no readable state (falling back to empty): {err}"
            )],
            fresh: true,
        },
    }
}

fn load_one(path: &Path, key: &[u8; 32]) -> Result<StateDocument, PersistError> {
    let sealed = std::fs::read(path).map_err(|source| PersistError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let (plain, _version) = crypto::open(&sealed, key).map_err(PersistError::Seal)?;
    let doc = deserialize(&plain).map_err(|err| match err {
        PersistError::Decode { detail, .. } => PersistError::Decode {
            path: path.display().to_string(),
            detail,
        },
        other => other,
    })?;
    Ok(doc)
}

/// Metadata kept alongside backups (info surface for the web UI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveStamp {
    pub ts: u64,
    pub bytes: usize,
    pub schema_version: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc::SCHEMA_VERSION;

    fn key() -> [u8; 32] {
        *crypto::derive_key("persist-tests")
    }

    fn doc_with_user(handle: &str) -> StateDocument {
        let mut doc = StateDocument::empty();
        doc.users.insert(
            handle.to_string(),
            crate::doc::UserRecord {
                email: format!("{handle}@example.net"),
                handle: handle.to_string(),
                ..Default::default()
            },
        );
        doc
    }

    #[test]
    fn save_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        let doc = doc_with_user("rewound");
        save(&path, &doc, &key()).unwrap();
        let report = load_with_fallback(&path, &key()).unwrap();
        assert_eq!(report.document, doc);
        assert!(!report.fresh);
        assert!(report.alarms.is_empty());
        assert_eq!(report.source, path);
    }

    #[test]
    fn corrupt_primary_falls_back_to_tilde() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        save(&path, &doc_with_user("v1"), &key()).unwrap();
        save(&path, &doc_with_user("v2"), &key()).unwrap(); // rotates v1 into ~
                                                            // Simulate a torn write: garbage over the primary.
        std::fs::write(&path, b"\x00GARBAGE-NOT-SEALED").unwrap();
        let report = load_with_fallback(&path, &key()).unwrap();
        assert_eq!(report.document, doc_with_user("v1"), "tilde restored v1");
        assert!(
            report.alarms.iter().any(|alarm| alarm.contains("ERROR")),
            "primary failure must alarm: {:?}",
            report.alarms
        );
        assert_eq!(report.source, tilde_backup(&path));
    }

    #[test]
    fn corrupt_primary_and_tilde_falls_back_to_daily() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        save(&path, &doc_with_user("daily"), &key()).unwrap();
        let backup = daily_backup(&path, "20260101").unwrap();
        assert!(backup.exists());
        save(&path, &doc_with_user("v2"), &key()).unwrap();
        // Destroy both primary and tilde.
        std::fs::write(&path, b"junk").unwrap();
        std::fs::write(tilde_backup(&path), b"junk2").unwrap();
        let report = load_with_fallback(&path, &key()).unwrap();
        assert_eq!(report.document, doc_with_user("daily"));
        assert_eq!(report.alarms.len(), 2);
    }

    #[test]
    fn fresh_install_yields_empty_document() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        let report = load_with_fallback(&path, &key()).unwrap();
        assert!(report.fresh);
        assert_eq!(report.document, StateDocument::empty());
    }

    #[test]
    fn total_loss_degrades_to_empty_with_alarm() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        std::fs::write(&path, b"junk").unwrap();
        let report = load_or_empty(&path, &key());
        assert_eq!(report.document, StateDocument::empty());
        assert!(!report.alarms.is_empty(), "total loss must be loud");
    }

    #[test]
    fn daily_backup_rotation_keeps_newest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        save(&path, &doc_with_user("x"), &key()).unwrap();
        for day in 1..=10u32 {
            let tag = format!("202601{day:02}");
            daily_backup(&path, &tag).unwrap();
        }
        let backup_dir = dir.path().join("backups");
        let count = std::fs::read_dir(&backup_dir).unwrap().count();
        assert_eq!(count, DAILY_BACKUPS_KEPT);
        // The newest (20260110) survived.
        assert!(backup_dir.join("state-20260110.eg").exists());
        assert!(!backup_dir.join("state-20260101.eg").exists());
    }

    #[test]
    fn deserialize_rejects_garbage_never_panics() {
        let mut state: u64 = 0xfeed_beef;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        for _ in 0..5_000 {
            let len = (next() % 1024) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (next() & 0xff) as u8).collect();
            let _ = deserialize(&bytes);
        }
        // Truncations of a real blob.
        let bytes = serialize(&doc_with_user("x")).unwrap();
        for end in 0..bytes.len() {
            assert!(deserialize(&bytes[..end]).is_err());
        }
        assert!(deserialize(&bytes).is_ok());
    }

    #[test]
    fn wrong_key_falls_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        save(&path, &doc_with_user("x"), &key()).unwrap();
        let wrong = *crypto::derive_key("other-secret");
        let report = load_or_empty(&path, &wrong);
        assert!(report.fresh, "unopenable state degrades to empty");
        assert!(report.alarms.iter().any(|a| a.contains("ERROR")));
    }

    #[test]
    fn schema_version_in_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.eg");
        save(&path, &StateDocument::empty(), &key()).unwrap();
        let sealed = std::fs::read(&path).unwrap();
        let (_, version) = crypto::open(&sealed, &key()).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }
}
