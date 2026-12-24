//! Update-subsystem transfer framing (openspec change
//! `add-fleet-updates`): one framed push per deploy —
//! `EGUP <proto> <sig_len BE u32> <artifact_len BE u32> <sig hex> <artifact>`
//! over the `egregore-update@egregore` SSH channel. Assembly is
//! incremental and bounded; an interrupted transfer simply never
//! completes (the SSH session stays alive).

use thiserror::Error;

pub const MAGIC: &[u8; 4] = b"EGUP";
pub const PROTOCOL: u8 = 1;
/// Signature (hex ASCII) bound.
const MAX_SIG: usize = 1024;
/// Artifact bound (128 MiB — generous for release binaries).
const MAX_ARTIFACT: usize = 128 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("bad magic or truncated header")]
    BadHeader,
    #[error("declared lengths exceed the transfer bounds")]
    Oversized,
    #[error("unknown protocol version {0}")]
    BadProtocol(u8),
}

/// Render one complete transfer frame.
pub fn frame(signature_hex: &str, artifact: &[u8]) -> Result<Vec<u8>, WireError> {
    let sig = signature_hex.as_bytes();
    if sig.len() > MAX_SIG || artifact.len() > MAX_ARTIFACT {
        return Err(WireError::Oversized);
    }
    let mut out = Vec::with_capacity(
        13usize
            .saturating_add(sig.len())
            .saturating_add(artifact.len()),
    );
    out.extend_from_slice(MAGIC);
    out.push(PROTOCOL);
    out.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    out.extend_from_slice(&(artifact.len() as u32).to_be_bytes());
    out.extend_from_slice(sig);
    out.extend_from_slice(artifact);
    Ok(out)
}

/// Incremental receiver for one framed transfer.
#[derive(Debug, Default)]
pub struct UpdateAssembler {
    buf: Vec<u8>,
    complete: Option<(String, Vec<u8>)>,
}

impl UpdateAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed stream bytes; `Ok(true)` once the transfer is complete
    /// (then [`UpdateAssembler::take`]).
    pub fn feed(&mut self, bytes: &[u8]) -> Result<bool, WireError> {
        if self.complete.is_some() {
            return Ok(true);
        }
        self.buf.extend_from_slice(bytes);
        // Header: MAGIC(4) proto(1) sig_len(4) artifact_len(4).
        if self.buf.len() < 13 {
            return Ok(false);
        }
        if !self.buf.starts_with(MAGIC) {
            return Err(WireError::BadHeader);
        }
        let proto = *self.buf.get(4).unwrap_or(&0);
        if proto != PROTOCOL {
            return Err(WireError::BadProtocol(proto));
        }
        let read_len = |range: std::ops::Range<usize>| -> usize {
            u32::from_be_bytes(
                self.buf
                    .get(range)
                    .and_then(|s| s.try_into().ok())
                    .unwrap_or([0; 4]),
            ) as usize
        };
        let sig_len = read_len(5..9);
        let artifact_len = read_len(9..13);
        if sig_len > MAX_SIG || artifact_len > MAX_ARTIFACT {
            return Err(WireError::Oversized);
        }
        let total = 13usize.saturating_add(sig_len).saturating_add(artifact_len);
        if self.buf.len() < total {
            return Ok(false);
        }
        let artifact_start = 13usize.saturating_add(sig_len);
        let sig_hex = String::from_utf8_lossy(self.buf.get(13..artifact_start).unwrap_or(&[]))
            .trim()
            .to_string();
        let artifact = self.buf.get(artifact_start..total).unwrap_or(&[]).to_vec();
        self.buf.clear();
        self.complete = Some((sig_hex, artifact));
        Ok(true)
    }

    /// Take the completed transfer, if any.
    pub fn take(&mut self) -> Option<(String, Vec<u8>)> {
        self.complete.take()
    }
}

/// The deploy-offer decision: respect the `update-hub` bot flag and
/// the buildts comparison (numeric artifact versions are buildts
/// stamps); `force` re-offers regardless.
pub fn should_offer(
    update_hub: bool,
    bot_buildts: u64,
    artifact_version: &str,
    force: bool,
) -> bool {
    if !update_hub {
        return false;
    }
    if force {
        return true;
    }
    match artifact_version.parse::<u64>() {
        Ok(artifact_buildts) => artifact_buildts > bot_buildts,
        // Non-numeric versions are always offered (manual versioning).
        Err(_) => true,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn frame_round_trip_incremental() {
        let (sig, artifact) = ("ab".repeat(64), b"binary bytes".to_vec());
        let wire = frame(&sig, &artifact).unwrap();
        let mut asm = UpdateAssembler::new();
        // Drip-feed in odd chunks: incomplete until the final chunk.
        let chunks: Vec<&[u8]> = wire.chunks(3).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let done = asm.feed(chunk).unwrap();
            assert_eq!(done, i + 1 == chunks.len(), "completion only at the end");
        }
        assert!(asm.feed(b"").unwrap());
        let (got_sig, got_artifact) = asm.take().unwrap();
        assert_eq!(got_sig, sig);
        assert_eq!(got_artifact, artifact);
        assert!(asm.take().is_none());
    }

    #[test]
    fn interrupted_transfer_never_completes() {
        let wire = frame(&"cd".repeat(64), &b"x".repeat(4096)).unwrap();
        let mut asm = UpdateAssembler::new();
        let half = wire.len().checked_div(2).unwrap_or(0);
        assert!(!asm.feed(&wire.get(..half).unwrap_or(&[])).unwrap());
        assert!(asm.take().is_none(), "no partial installs");
    }

    #[test]
    fn bad_and_oversized_frames_rejected() {
        let mut asm = UpdateAssembler::new();
        assert_eq!(
            asm.feed(b"NOPE123456789").unwrap_err(),
            WireError::BadHeader
        );
        let mut asm = UpdateAssembler::new();
        asm.feed(b"EGUP").unwrap();
        assert_eq!(
            asm.feed(&[9, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0]).unwrap_err(),
            WireError::BadProtocol(9)
        );
        assert_eq!(
            frame(&"a".repeat(2048), b"x").unwrap_err(),
            WireError::Oversized
        );
    }

    #[test]
    fn offer_decision_matrix() {
        // update-hub flag gates everything.
        assert!(!should_offer(false, 0, "999", true));
        assert!(should_offer(true, 0, "999", false));
        // buildts comparison: only strictly newer.
        assert!(!should_offer(true, 100, "100", false));
        assert!(should_offer(true, 100, "101", false));
        assert!(!should_offer(true, 200, "101", false));
        // force overrides a stale buildts.
        assert!(should_offer(true, 200, "101", true));
        // Non-numeric versions always offered.
        assert!(should_offer(true, u64::MAX, "v2.0.0-rc1", false));
    }
}
