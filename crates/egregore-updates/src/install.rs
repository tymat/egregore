//! Atomic self-replacement (openspec change `add-fleet-updates'):
//! write-temp → fsync → chmod 0755 → rename over the running
//! executable, retaining the previous binary per node for rollback.
//! Any failure leaves the current binary running.

use std::io::Write;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum InstallError {
    #[error("I/O failure: {0}")]
    Io(String),
    #[error("no previous binary is retained for rollback")]
    NoPrevious,
}

/// The retained-previous suffix next to the executable.
const OLD_SUFFIX: &str = ".old";

/// Where the running executable lives (best effort; errors surface
/// at install time).
pub fn current_exe() -> Result<PathBuf, InstallError> {
    std::env::current_exe().map_err(|e| InstallError::Io(e.to_string()))
}

/// Install `bytes` as the new binary at `exe_path`:
/// 1. the current binary moves to `<exe>.old` (retained for
///    rollback),
/// 2. the new bytes land in a temp sibling, fsynced and 0755,
/// 3. atomically renamed into place.
/// A failure at any step attempts to restore the previous state.
#[cfg(unix)]
pub fn install_atomic(exe_path: &Path, bytes: &[u8]) -> Result<(), InstallError> {
    let dir = exe_path
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| InstallError::Io("no parent directory".to_string()))?;
    let old_path = retained_path(exe_path);
    // Retain the current binary (best effort — a missing current file
    // still allows a fresh install).
    let had_old = match std::fs::rename(exe_path, &old_path) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(InstallError::Io(err.to_string())),
    };
    // Temp sibling in the same filesystem (rename cannot cross them).
    let tmp_path = dir.join(format!(
        ".{}.new-{}",
        exe_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("egregore"),
        std::process::id()
    ));
    let write_result = (|| -> Result<(), InstallError> {
        let mut file = std::fs::File::create(&tmp_path).map_err(io)?;
        file.write_all(bytes).map_err(io)?;
        file.sync_all().map_err(io)?;
        drop(file);
        set_executable(&tmp_path)?;
        std::fs::rename(&tmp_path, exe_path).map_err(io)?;
        // fsync the directory so the rename is durable.
        dir_fsync(&dir)?;
        Ok(())
    })();
    match write_result {
        Ok(()) => Ok(()),
        Err(err) => {
            // Failure semantics: restore the previous binary and
            // remove the partial temp file.
            let _ = std::fs::remove_file(&tmp_path);
            if had_old {
                let _ = std::fs::rename(&old_path, exe_path);
            }
            Err(err)
        }
    }
}

/// Roll back to the retained previous binary.
pub fn rollback(exe_path: &Path) -> Result<(), InstallError> {
    let old_path = retained_path(exe_path);
    if !old_path.exists() {
        return Err(InstallError::NoPrevious);
    }
    std::fs::rename(&old_path, exe_path).map_err(|e| InstallError::Io(e.to_string()))
}

/// The retained-previous path for an executable.
pub fn retained_path(exe_path: &Path) -> PathBuf {
    let mut name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("egregore")
        .to_string();
    name.push_str(OLD_SUFFIX);
    exe_path
        .parent()
        .map(|p| p.join(name.clone()))
        .unwrap_or(PathBuf::from(name))
}

fn io(err: std::io::Error) -> InstallError {
    InstallError::Io(err.to_string())
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<(), InstallError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(io)
}

#[cfg(unix)]
fn dir_fsync(dir: &Path) -> Result<(), InstallError> {
    std::fs::File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(io)
}

/// Re-exec the (newly installed) binary with the current arguments.
/// Only called after a successful install; on failure the caller
/// keeps running the old process.
#[cfg(unix)]
pub fn re_exec() -> Result<(), InstallError> {
    use std::os::unix::process::CommandExt;
    let exe = current_exe()?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let error = std::process::Command::new(exe).args(&args).exec();
    // exec only returns on failure.
    Err(InstallError::Io(error.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn install_verify_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("egregore-test");
        std::fs::write(&exe, b"old binary v1").unwrap();
        // Install v2.
        install_atomic(&exe, b"new binary v2").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"new binary v2");
        // The previous binary is retained.
        assert_eq!(
            std::fs::read(retained_path(&exe)).unwrap(),
            b"old binary v1"
        );
        // The mode is executable.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&exe).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0o111);
        }
        // Rollback restores v1 and clears the retention.
        rollback(&exe).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"old binary v1");
        assert!(!retained_path(&exe).exists());
        // A second rollback has nothing to restore.
        assert_eq!(rollback(&exe), Err(InstallError::NoPrevious));
    }

    #[test]
    fn failed_install_restores_previous() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("egregore-test");
        std::fs::write(&exe, b"old binary v1").unwrap();
        // Pre-create the temp path as a DIRECTORY: the File::create
        // inside install fails → the old binary must be restored.
        let tmp = dir
            .path()
            .join(format!(".egregore-test.new-{}", std::process::id()));
        std::fs::create_dir(&tmp).unwrap();
        let result = install_atomic(&exe, b"new bytes");
        assert!(matches!(result, Err(InstallError::Io(_))), "{result:?}");
        assert_eq!(std::fs::read(&exe).unwrap(), b"old binary v1");
        std::fs::remove_dir(&tmp).unwrap();
    }
}
