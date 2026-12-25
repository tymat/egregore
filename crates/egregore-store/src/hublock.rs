//! Hub state-ownership lock (`add-resilient-enrollment`): the running
//! hub is the single writer of the encrypted state file. Tooling that
//! edits the state on disk directly (`gen-leaf-config --authorize`,
//! `import-state`) must not race it — the hub's in-memory copy would
//! clobber the tool's writes on its next save.
//!
//! The hub holds `<state>.hublock` containing its pid; a 60s refresh
//! keeps the mtime warm. Tools refuse while a live owner holds it.

use std::io;
use std::path::{Path, PathBuf};

/// Lock refresh cadence (the hub touches the file this often).
pub const REFRESH_SECS: u64 = 60;

/// A lock whose mtime is older than this is considered stale (a hub
/// that crashed without releasing, viewed from a mount where the pid
/// check is meaningless).
pub const STALE_AFTER_SECS: u64 = 5 * 60;

/// The lock path for a state file.
pub fn lock_path(state_path: &Path) -> PathBuf {
    let mut name = state_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".hublock");
    state_path.with_file_name(name)
}

fn write_pid(path: &Path) -> io::Result<()> {
    let pid = std::process::id();
    let tmp = path.with_extension("hublock.tmp");
    std::fs::write(&tmp, pid.to_string())?;
    // Atomic publish + mtime bump.
    std::fs::rename(&tmp, path)
}

/// Acquire (or re-acquire) the lock at hub startup.
pub fn acquire(state_path: &Path) -> io::Result<()> {
    write_pid(&lock_path(state_path))
}

/// Refresh the lock (mtime warmth). Failures are non-fatal for the
/// hub (a read-only state dir has worse problems already).
pub fn refresh(state_path: &Path) {
    let _ = write_pid(&lock_path(state_path));
}

/// Release on graceful shutdown.
pub fn release(state_path: &Path) -> io::Result<()> {
    std::fs::remove_file(lock_path(state_path))
}

/// Whether the recorded pid is alive on this host.
fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // Signal 0: existence probe. EPERM means alive under another
        // user; ESRCH means gone.
        let probe = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid as i32), None);
        matches!(probe, Ok(())) || matches!(probe, Err(nix::Error::EPERM))
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Check whether a live hub owns the state. `None` = safe to edit;
/// `Some(reason)` = refuse with this human explanation.
pub fn blocking_owner(state_path: &Path) -> Option<String> {
    let path = lock_path(state_path);
    let contents = std::fs::read_to_string(&path).ok()?;
    let pid = contents.trim().parse::<u32>().ok();
    if let Some(pid) = pid {
        if pid == std::process::id() {
            return None; // our own lock (hub-side tooling)
        }
        if pid_alive(pid) {
            return Some(format!("the hub (pid {pid}) is running and owns the state"));
        }
    }
    // Same-host dead pid, or a foreign mount: fall back to mtime
    // freshness.
    let meta = std::fs::metadata(&path).ok()?;
    let modified = meta.modified().ok()?;
    let age = modified.elapsed().ok()?;
    if age.as_secs() < STALE_AFTER_SECS {
        return Some(format!(
            "a hub lock was refreshed {}s ago (pid {}) — assume the hub is live",
            age.as_secs(),
            contents.trim()
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn acquire_blocks_while_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state.eg");
        acquire(&state).unwrap();
        // Our own pid never blocks tooling run from the same process
        // (tests); simulate a foreign live pid by writing one that
        // exists: pid 1 is alive on unix test hosts.
        std::fs::write(lock_path(&state), "1").unwrap();
        assert!(blocking_owner(&state).is_some(), "live pid 1 must block");
        // A dead pid with a stale mtime does not.
        std::fs::write(lock_path(&state), "999999999").unwrap();
        let path = lock_path(&state);
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        let old = std::time::SystemTime::now()
            .checked_sub(std::time::Duration::from_secs(STALE_AFTER_SECS + 60))
            .unwrap();
        file.set_modified(old).unwrap();
        drop(file);
        assert!(
            blocking_owner(&state).is_none(),
            "stale lock must not block"
        );
        // Release clears it.
        release(&state);
        assert!(blocking_owner(&state).is_none());
    }

    #[test]
    fn missing_lock_never_blocks() {
        let dir = tempfile::tempdir().unwrap();
        assert!(blocking_owner(&dir.path().join("absent.eg")).is_none());
    }
}
