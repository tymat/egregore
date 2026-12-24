//! Line session over a byte stream: frame I/O with the 8 KiB cap and
//! rate-limited drop logging for oversized/garbage lines.

use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::sync::mpsc;

use crate::codec::{self, Frame};

/// How often a "dropped line" warning is emitted per session (docs/
/// ARCHITECTURE.md §8.2: rate-limited, at most one per 10 seconds).
const DROP_ALERT_INTERVAL: Duration = Duration::from_secs(10);

/// Errors that end a session (transport-level; protocol errors are
/// per-line drops and never end it).
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("stream closed")]
    Closed,
    #[error("write failed: {0}")]
    Write(String),
}

/// Events emitted while a session runs.
#[derive(Debug, Clone)]
pub enum SessionEvent {
    /// A well-formed frame arrived.
    Frame(Frame),
    /// A line was dropped (oversized or malformed); `first_in_window`
    /// is true only for the first drop per alert interval.
    DroppedLine {
        reason: String,
        first_in_window: bool,
    },
}

/// Read frames from a byte stream until EOF. Each well-formed line
/// becomes a [`SessionEvent::Frame`]; oversized/malformed lines are
/// dropped with rate-limited warnings. Never panics on any input.
pub async fn pump_reader<R>(
    stream: R,
    events: mpsc::Sender<SessionEvent>,
) -> Result<(), SessionError>
where
    R: AsyncRead + Unpin,
{
    let mut reader = BufReader::new(stream);
    let mut last_alert = Option::<Instant>::None;
    let mut dropped_in_window: u64 = 0;
    let mut line = String::new();
    loop {
        line.clear();
        let bytes = reader
            .read_line(&mut line)
            .await
            .map_err(|err| SessionError::Write(err.to_string()))?;
        if bytes == 0 {
            return Err(SessionError::Closed);
        }
        if line.len() > codec::MAX_LINE {
            // The line is already consumed from the stream; drop it.
            report_drop(
                &events,
                &mut last_alert,
                &mut dropped_in_window,
                "oversized line",
            )
            .await;
            continue;
        }
        match codec::parse_line(&line) {
            Ok(frame) => {
                let _ = events.send(SessionEvent::Frame(frame)).await;
            }
            Err(err) => {
                report_drop(
                    &events,
                    &mut last_alert,
                    &mut dropped_in_window,
                    &err.to_string(),
                )
                .await;
            }
        }
    }
}

async fn report_drop(
    events: &mpsc::Sender<SessionEvent>,
    last_alert: &mut Option<Instant>,
    dropped_in_window: &mut u64,
    reason: &str,
) {
    *dropped_in_window = dropped_in_window.saturating_add(1);
    let now = Instant::now();
    let first = match *last_alert {
        None => true,
        Some(last) => now.duration_since(last) >= DROP_ALERT_INTERVAL,
    };
    if first {
        *last_alert = Some(now);
        let count = *dropped_in_window;
        let _ = events
            .send(SessionEvent::DroppedLine {
                reason: format!("{reason} (and {count} drop(s) this window)"),
                first_in_window: true,
            })
            .await;
        *dropped_in_window = 0;
    }
}

/// Write frames to a byte stream as newline-terminated lines.
pub async fn write_frame<W>(stream: &mut W, frame: &Frame) -> Result<(), SessionError>
where
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let mut line = frame.render();
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .await
        .map_err(|err| SessionError::Write(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reads_frames_and_drops_garbage_with_rate_limit() {
        let (client, server) = tokio::io::duplex(8192);
        let (tx, mut rx) = mpsc::channel(64);
        let reader = tokio::spawn(pump_reader(client, tx));

        let mut writer = server;
        write_frame(&mut writer, &Frame::new("c", &["user@a", "0", "hello"]))
            .await
            .unwrap();
        write_frame(&mut writer, &Frame::ping(1)).await.unwrap();
        // Garbage lines: dropped, one alert total (rate limited).
        use tokio::io::AsyncWriteExt;
        let _ = writer.write_all(b"!!!bad-code x\n").await;
        let _ = writer.write_all(b"\n").await;
        let _ = writer.write_all(b"\t\n").await;
        // Oversized line.
        let oversized = format!("{} pad\n", "x".repeat(codec::MAX_LINE + 10));
        let _ = writer.write_all(oversized.as_bytes()).await;
        // A good frame after the garbage still arrives.
        write_frame(&mut writer, &Frame::end_link()).await.unwrap();
        drop(writer);

        let mut frames = Vec::new();
        let mut drops = 0;
        while let Some(event) = rx.recv().await {
            match event {
                SessionEvent::Frame(frame) => frames.push(frame),
                SessionEvent::DroppedLine { .. } => drops += 1,
            }
        }
        assert_eq!(frames.len(), 3, "frames: {frames:?}");
        assert_eq!(frames.get(2), Some(&Frame::end_link()));
        assert_eq!(drops, 1, "rate limit: expected exactly one alert");
        let _ = reader.await;
    }
}
