//! Line framing over an inbound IRC stream (untrusted-input
//! posture): CRLF splitting with the RFC length cap, over-long line
//! DISCARD (never a growing buffer), and a hard total-buffer bound
//! so a hostile server cannot exhaust memory.

use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::line::LINE_MAX;

/// Total read-buffer bound: a line longer than this is discarded
/// byte-by-byte until the next newline.
const BUFFER_CAP: usize = LINE_MAX * 2;

/// Framed reader over one connection.
pub struct LineReader<R: AsyncRead + Unpin> {
    stream: R,
    buffer: Vec<u8>,
    /// Discarded-bytes counter (diagnostics/metrics).
    discarded: u64,
    discarded_lines: u64,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    pub fn new(stream: R) -> Self {
        LineReader {
            stream,
            buffer: Vec::with_capacity(BUFFER_CAP),
            discarded: 0,
            discarded_lines: 0,
        }
    }

    /// Read the next line (CRLF/LF tolerated, CR stripped). `None`
    /// at EOF. Over-long lines are consumed and skipped: the
    /// connection survives, the poison line does not.
    pub async fn next_line(&mut self) -> std::io::Result<Option<String>> {
        loop {
            if let Some(pos) = self.buffer.iter().position(|b| *b == b'\n') {
                let mut line: Vec<u8> = self.buffer.drain(..=pos).collect();
                line.pop(); // \n
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if line.len() > LINE_MAX {
                    self.discarded_lines = self.discarded_lines.saturating_add(1);
                    self.discarded = self
                        .discarded
                        .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
                    continue; // skip the poison line entirely
                }
                match String::from_utf8(line) {
                    Ok(text) => return Ok(Some(text)),
                    Err(_) => {
                        // Invalid UTF-8 is poison too: drop it, keep
                        // the connection.
                        self.discarded_lines = self.discarded_lines.saturating_add(1);
                        continue;
                    }
                }
            }
            // Need more bytes. If the buffer is already at the cap,
            // drop the leading half — the line is doomed to be
            // over-long anyway.
            if self.buffer.len() >= BUFFER_CAP {
                let drop = BUFFER_CAP >> 1;
                self.discarded = self
                    .discarded
                    .saturating_add(u64::try_from(drop).unwrap_or(u64::MAX));
                self.buffer.drain(..drop);
                self.discarded_lines = self.discarded_lines.saturating_add(1);
            }
            let mut chunk = [0u8; 1024];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Ok(None); // EOF
            }
            if let Some(bytes) = chunk.get(..n) {
                self.buffer.extend_from_slice(bytes);
            }
        }
    }

    /// (bytes, lines) discarded so far.
    pub fn discarded(&self) -> (u64, u64) {
        (self.discarded, self.discarded_lines)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn frames_crlf_and_lf() {
        let mut reader = {
            let (client, mut server) = tokio::io::duplex(4096);
            server
                .write_all(b":s 001 me :hi\r\nPING :x\n")
                .await
                .unwrap();
            server.shutdown().await.unwrap();
            LineReader::new(client)
        };
        assert_eq!(
            reader.next_line().await.unwrap().as_deref(),
            Some(":s 001 me :hi")
        );
        assert_eq!(
            reader.next_line().await.unwrap().as_deref(),
            Some("PING :x")
        );
        assert_eq!(reader.next_line().await.unwrap(), None);
    }

    #[tokio::test]
    async fn overlong_lines_are_discarded_not_fatal() {
        let mut reader = {
            let (client, mut server) = tokio::io::duplex(8192);
            // One legal line, a 5000-byte poison line, then legal.
            let mut data = Vec::new();
            data.extend_from_slice(b"OK :first\r\n:");
            data.extend(std::iter::repeat_n(b'a', 5000));
            data.extend_from_slice(b"\r\nOK :second\r\n");
            server.write_all(&data).await.unwrap();
            server.shutdown().await.unwrap();
            LineReader::new(client)
        };
        assert_eq!(
            reader.next_line().await.unwrap().as_deref(),
            Some("OK :first")
        );
        assert_eq!(
            reader.next_line().await.unwrap().as_deref(),
            Some("OK :second")
        );
        assert_eq!(reader.next_line().await.unwrap(), None);
        let (bytes, lines) = reader.discarded();
        assert!(bytes >= 5000, "{bytes}");
        assert!(lines >= 1, "{lines}");
    }

    #[tokio::test]
    async fn newline_flood_without_newlines_cannot_grow_memory() {
        // A hostile server sends megabytes with no newline: the
        // buffer stays bounded and the connection still frames
        // afterwards.
        let mut reader = {
            let (client, mut server) = tokio::io::duplex(4096);
            let flood = vec![b'x'; 200_000];
            tokio::spawn(async move {
                let _ = server.write_all(&flood).await;
                let _ = server.write_all(b"\r\nGOOD :line\r\n").await;
                let _ = server.shutdown().await;
            });
            LineReader::new(client)
        };
        assert_eq!(
            reader.next_line().await.unwrap().as_deref(),
            Some("GOOD :line")
        );
        let (bytes, _) = reader.discarded();
        assert!(bytes >= 100_000, "{bytes}");
    }
}
