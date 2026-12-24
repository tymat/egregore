//! Leaf launcher: one supervised child process per declared bot
//! (docs/ARCHITECTURE.md §7.1).
//!
//! The launcher reads the shared config and supervises children —
//! start, restart-with-backoff, signal forwarding, graceful stop. It
//! shares no state with them.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::process::{Child, Command};
use tokio::sync::watch;

use egregore_core::config::LeafConfig;

#[derive(Debug, Error)]
pub enum LauncherError {
    #[error("cannot locate the current executable: {0}")]
    Exe(String),
}

/// First backoff delay (1s), doubling from there.
const BASE_BACKOFF_MS: u64 = 1_000;
/// Backoff ceiling (2^6 * 1s = 64s, clamped to 60s).
const MAX_BACKOFF_MS: u64 = 60_000;
/// Uptime after which a restart resets the backoff (sustained health).
const HEALTHY_UPTIME: Duration = Duration::from_secs(60);
/// How long children get to exit after SIGTERM before SIGKILL.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Bounded exponential restart backoff: 1s, 2s, 4s … capped at 60s.
#[derive(Debug, Clone, Default)]
pub struct Backoff {
    attempt: u32,
}

impl Backoff {
    pub fn next(&mut self) -> Duration {
        let exp = self.attempt.min(6);
        let ms = BASE_BACKOFF_MS
            .checked_shl(exp)
            .unwrap_or(MAX_BACKOFF_MS)
            .min(MAX_BACKOFF_MS);
        self.attempt = self.attempt.saturating_add(1);
        Duration::from_millis(ms)
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

/// Run the launcher until a termination signal arrives.
pub async fn run(config_path: PathBuf, cfg: LeafConfig) -> Result<(), LauncherError> {
    let exe = std::env::current_exe().map_err(|err| LauncherError::Exe(err.to_string()))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::with_capacity(cfg.bots.len());
    for bot in &cfg.bots {
        tasks.push(tokio::spawn(supervise(
            exe.clone(),
            config_path.clone(),
            bot.nick.clone(),
            shutdown_rx.clone(),
        )));
    }
    eprintln!(
        "egregore: launcher: supervising {} bot(s); Ctrl+C to stop",
        cfg.bots.len()
    );

    wait_for_signal().await;
    eprintln!("egregore: launcher: shutting down");
    let _ = shutdown_tx.send(true);
    for task in tasks {
        let _ = task.await;
    }
    eprintln!("egregore: launcher: all bots stopped");
    Ok(())
}

async fn supervise(
    exe: PathBuf,
    config_path: PathBuf,
    nick: String,
    shutdown: watch::Receiver<bool>,
) {
    let mut shutdown = shutdown;
    let mut backoff = Backoff::default();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let spawned = Command::new(&exe)
            .arg("-c")
            .arg(&config_path)
            .arg("--bot")
            .arg(&nick)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn();
        let mut child = match spawned {
            Ok(child) => child,
            Err(err) => {
                eprintln!(
                    "egregore: launcher: cannot spawn `{nick}`: {err}; \
                     retrying with backoff"
                );
                tokio::time::sleep(backoff.next()).await;
                continue;
            }
        };
        let started = Instant::now();

        tokio::select! {
            status = child.wait() => match status {
                Err(err) => {
                    eprintln!(
                        "egregore: launcher: waiting on `{nick}` failed: {err}"
                    );
                    tokio::time::sleep(backoff.next()).await;
                }
                Ok(status) if status.success() => {
                    eprintln!(
                        "egregore: launcher: `{nick}` exited cleanly; \
                         not restarting"
                    );
                    break;
                }
                Ok(status) => {
                    eprintln!(
                        "egregore: launcher: `{nick}` exited with {status}; \
                         restarting with backoff"
                    );
                    if started.elapsed() >= HEALTHY_UPTIME {
                        backoff.reset();
                    }
                    tokio::time::sleep(backoff.next()).await;
                }
            },
            _ = wait_shutdown(&mut shutdown) => {
                graceful_stop(&mut child, &nick).await;
                break;
            }
        }
    }
}

/// Resolve when the shutdown flag is set (or the sender is gone).
async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// SIGTERM the child, wait up to the grace period, then SIGKILL.
async fn graceful_stop(child: &mut Child, nick: &str) {
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            let target = nix::unistd::Pid::from_raw(pid as i32);
            if let Err(err) = nix::sys::signal::kill(target, nix::sys::signal::SIGTERM) {
                eprintln!("egregore: launcher: SIGTERM to `{nick}` failed: {err}");
            }
        }
    }
    #[cfg(not(unix))]
    let _ = nick;

    if tokio::time::timeout(SHUTDOWN_GRACE, child.wait())
        .await
        .is_err()
    {
        eprintln!(
            "egregore: launcher: `{nick}` did not stop within \
             {SHUTDOWN_GRACE:?}; killing"
        );
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// Block until a process termination signal arrives.
pub async fn wait_for_signal() {
    #[cfg(unix)]
    {
        let term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate());
        let mut term = match term {
            Ok(signal) => signal,
            Err(err) => {
                eprintln!(
                    "egregore: cannot install SIGTERM handler ({err}); \
                     falling back to Ctrl+C only"
                );
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        let int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt());
        let mut int = match int {
            Ok(signal) => signal,
            Err(err) => {
                eprintln!(
                    "egregore: cannot install SIGINT handler ({err}); \
                     waiting for SIGTERM only"
                );
                term.recv().await;
                return;
            }
        };
        tokio::select! {
            _ = term.recv() => {},
            _ = int.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_then_caps() {
        let mut backoff = Backoff::default();
        let expected: [u64; 9] = [
            1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000,
        ];
        for want in expected {
            assert_eq!(backoff.next().as_millis(), u128::from(want));
        }
    }

    #[test]
    fn backoff_resets() {
        let mut backoff = Backoff::default();
        let _ = backoff.next();
        let _ = backoff.next();
        let _ = backoff.next();
        backoff.reset();
        assert_eq!(backoff.next().as_millis(), 1_000);
    }
}
