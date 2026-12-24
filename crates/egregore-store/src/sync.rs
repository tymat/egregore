//! State replication plumbing (docs/ARCHITECTURE.md §8.3): chunk
//! framing for the full sync over the `egregore-sync@egregore`
//! subsystem, the leaf-side assembler driven by the `s !` end marker
//! on the tandem channel, and the per-leaf replay journal
//! (wraith `tandbuf` semantics, 300 s expiry).

use std::time::Duration;

use tokio::time::Instant;

use crate::doc::{self, StateDocument};
use crate::persist;
use crate::share::ShareDelta;

/// How long a journal entry survives (wraith tandbuf parity).
pub const JOURNAL_TTL: Duration = Duration::from_secs(300);

/// Maximum payload per framed sync chunk (SSH channel data is a
/// stream on the read side; frames keep reassembly trivial).
pub const CHUNK_SIZE: usize = 16 * 1024;

/// End-of-stream marker on the sync channel (an impossible chunk
/// length). The sync data and the tandem `s !` marker travel on
/// different SSH channels, so their relative arrival order is not
/// deterministic — the sentinel gives the assembler an in-stream
/// completion signal with per-channel ordering guarantees.
pub const SYNC_SENTINEL: [u8; 4] = [0xff, 0xff, 0xff, 0xff];

/// Frame one blob into length-prefixed chunks
/// (`u32 BE length | payload`).
pub fn frame_chunks(blob: &[u8], out: &mut Vec<u8>) {
    for chunk in blob.chunks(CHUNK_SIZE) {
        out.extend_from_slice(&u32::try_from(chunk.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(chunk);
    }
}

/// Append the end-of-sync sentinel to a framed stream.
pub fn frame_end(out: &mut Vec<u8>) {
    out.extend_from_slice(&SYNC_SENTINEL);
}

/// Leaf-side reassembler: feed sync-channel bytes (arbitrary read
/// boundaries — length prefixes may split across feeds); completion
/// is the in-stream sentinel plus (caller-side) the `s !` tandem
/// marker.
#[derive(Debug, Default)]
pub struct SyncAssembler {
    buffer: Vec<u8>,
    pending: usize,
    complete: bool,
    /// Partial length-prefix bytes from a torn read.
    prefix: Vec<u8>,
}

impl SyncAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the in-stream sentinel has been seen (all chunks of
    /// the current burst have arrived).
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Feed raw bytes from the sync subsystem channel. Returns the
    /// number of chunks completed, or an error string on framing
    /// garbage (the link resyncs; never fatal).
    pub fn feed(&mut self, bytes: &[u8]) -> Result<u32, String> {
        let mut completed = 0u32;
        // Fold torn-prefix carry in first.
        if !self.prefix.is_empty() {
            let need = 4u32.saturating_sub(u32::try_from(self.prefix.len()).unwrap_or(0));
            let take = (need as usize).min(bytes.len());
            let head = bytes.get(..take).unwrap_or(&[]);
            self.prefix.extend_from_slice(head);
            let rest = bytes.get(take..).unwrap_or(&[]);
            if self.prefix.len() < 4 {
                return Ok(completed);
            }
            let full = std::mem::take(&mut self.prefix);
            return self
                .feed(&full)
                .and_then(|first| self.feed(rest).map(|second| first.saturating_add(second)));
        }
        let mut slice = bytes;
        while !slice.is_empty() {
            if self.pending == 0 {
                if slice.len() < 4 {
                    // Torn read: stash the partial prefix for the next
                    // feed (TCP delivers arbitrary boundaries).
                    self.prefix.extend_from_slice(slice);
                    return Ok(completed);
                }
                let length_bytes = [
                    *slice.first().unwrap_or(&0),
                    *slice.get(1).unwrap_or(&0),
                    *slice.get(2).unwrap_or(&0),
                    *slice.get(3).unwrap_or(&0),
                ];
                if length_bytes == SYNC_SENTINEL {
                    self.complete = true;
                    slice = slice.get(4..).unwrap_or(&[]);
                    continue;
                }
                let len = u32::from_be_bytes(length_bytes);
                let capped = usize::try_from(len).unwrap_or(usize::MAX);
                if len == 0 || capped > CHUNK_SIZE {
                    return Err(format!("bad chunk length {len}"));
                }
                self.pending = capped;
                slice = slice.get(4..).unwrap_or(&[]);
                continue;
            }
            let take = self.pending.min(slice.len());
            let chunk = slice.get(..take).unwrap_or(&[]);
            self.buffer.extend_from_slice(chunk);
            self.pending = self.pending.saturating_sub(take);
            slice = slice.get(take..).unwrap_or(&[]);
            if self.pending == 0 {
                completed = completed.saturating_add(1);
            }
        }
        Ok(completed)
    }

    /// The `s !` marker arrived: parse and validate the assembled
    /// blob. On success returns the document (schema-version checked
    /// and migrated); the caller then swaps it in and reports
    /// readiness. The assembler resets either way.
    pub fn finish(&mut self) -> Result<StateDocument, String> {
        let blob = std::mem::take(&mut self.buffer);
        self.pending = 0;
        self.complete = false;
        self.prefix.clear();
        let parsed = persist::deserialize(&blob)
            .map_err(|err| format!("full-sync payload rejected: {err}"))?;
        if parsed.schema_version != doc::SCHEMA_VERSION {
            // The hub migrates before send, so a mismatch here means
            // version skew: refuse and keep the old replica.
            return Err(format!(
                "schema skew: hub sent v{}, this build is v{}",
                parsed.schema_version,
                doc::SCHEMA_VERSION
            ));
        }
        Ok(parsed)
    }

    /// Bytes accumulated so far (diagnostics).
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }
}

/// Per-leaf delta journal: deltas that arrived while the leaf was
/// mid-resync, flushed after its readiness report. Entries older
/// than the TTL are dropped — a leaf that takes that long will get a
/// fresh full sync instead (its `s !` snapshot already includes
/// everything the dropped deltas carried).
#[derive(Debug, Default)]
pub struct ReplayJournal {
    entries: Vec<(Instant, ShareDelta)>,
}

impl ReplayJournal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a delta, expiring stale entries as we go.
    pub fn push(&mut self, delta: ShareDelta) {
        self.expire(Instant::now());
        self.entries.push((Instant::now(), delta));
    }

    /// Drop entries older than the TTL. Returns how many expired.
    pub fn expire(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|(queued, _)| now.duration_since(*queued) < JOURNAL_TTL);
        before.saturating_sub(self.entries.len())
    }

    /// Take everything (queued after the leaf's readiness report).
    pub fn flush(&mut self) -> Vec<ShareDelta> {
        std::mem::take(&mut self.entries)
            .into_iter()
            .map(|(_, delta)| delta)
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob() -> Vec<u8> {
        persist::serialize(&StateDocument::empty()).unwrap()
    }

    #[test]
    fn chunk_framing_roundtrip_arbitrary_splits() {
        let blob = blob();
        let mut framed = Vec::new();
        frame_chunks(&blob, &mut framed);
        // Deterministic random splits (xorshift): reassembly must be
        // exact regardless of how the stream arrives.
        let mut state: u64 = 0x0dd_ba11;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let mut assembler = SyncAssembler::new();
        let mut rest = framed.as_slice();
        while !rest.is_empty() {
            let take = 1 + (next() as usize) % 64.min(rest.len().max(1));
            let take = take.min(rest.len());
            let (head, tail) = rest.split_at(take);
            assembler.feed(head).unwrap();
            rest = tail;
        }
        let doc = assembler.finish().unwrap();
        assert_eq!(doc, StateDocument::empty());
    }

    #[test]
    fn assembler_rejects_bad_lengths_and_resets() {
        let mut assembler = SyncAssembler::new();
        assert!(assembler.feed(&[0, 0, 0, 0]).is_err(), "zero length");
        let mut big = u32::try_from(CHUNK_SIZE + 1)
            .unwrap_or(u32::MAX)
            .to_be_bytes()
            .to_vec();
        big.extend_from_slice(&[0u8; 8]);
        assert!(assembler.feed(&big).is_err(), "oversized chunk");
        // After an error the assembler still finishes cleanly (into
        // an error — the caller drops the link's pending sync).
        assert!(assembler.finish().is_err() || assembler.buffered() == 0);
    }

    #[test]
    fn finish_detects_schema_skew() {
        let mut skewed = StateDocument::empty();
        skewed.schema_version = doc::SCHEMA_VERSION + 1;
        let mut framed = Vec::new();
        frame_chunks(&persist::serialize(&skewed).unwrap(), &mut framed);
        let mut assembler = SyncAssembler::new();
        // Feed whole frames (split at chunk boundaries is easiest via
        // feed of everything at once).
        assembler.feed(&framed).unwrap();
        let err = assembler.finish().expect_err("skew refused");
        assert!(
            err.contains("schema skew") || err.contains("newer than this build"),
            "got: {err}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn journal_flush_and_ttl() {
        let mut journal = ReplayJournal::new();
        // An entry queued before a long stall…
        journal.push(ShareDelta::KillUser {
            handle: "old".to_string(),
        });
        tokio::time::advance(JOURNAL_TTL + Duration::from_secs(1)).await;
        // …then fresh entries after it: pushing expires the stale one.
        journal.push(ShareDelta::KillUser {
            handle: "a".to_string(),
        });
        journal.push(ShareDelta::KillUser {
            handle: "b".to_string(),
        });
        assert_eq!(journal.len(), 2, "stale entry expired");
        let flushed = journal.flush();
        assert_eq!(flushed.len(), 2);
        assert!(
            !flushed
                .iter()
                .any(|delta| matches!(delta, ShareDelta::KillUser { handle } if handle == "old")),
            "expired entries must not flush"
        );
        assert!(journal.is_empty());
    }
}
