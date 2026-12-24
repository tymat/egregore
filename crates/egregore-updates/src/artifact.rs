//! Signed update artifacts (openspec change `add-fleet-updates`;
//! FEATURES §14): `egregore-<target>-<version>` binaries with
//! detached Ed25519 signatures, verified on BOTH the hub (upload)
//! and each leaf (before install) against a pinned release key.

use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use thiserror::Error;

/// Errors on the artifact path; every one aborts the update with the
/// running version untouched.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UpdateError {
    #[error("artifact name must be egregious-<target>-<version> shaped")]
    BadName,
    #[error("the signature file is not valid hex")]
    BadSignatureHex,
    #[error("the signature does not verify against the release key")]
    SignatureMismatch,
    #[error("I/O failure: {0}")]
    Io(String),
}

/// One artifact's identity parsed from its file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactId {
    /// e.g. `x86_64-linux`.
    pub target: String,
    /// Free-form version string (no dashes).
    pub version: String,
}

impl ArtifactId {
    /// Parse `egregore-<target>-<version>` (target may itself carry
    /// dashes; the LAST dash splits version).
    pub fn parse(file_name: &str) -> Result<Self, UpdateError> {
        let Some(rest) = file_name.strip_prefix("egregore-") else {
            return Err(UpdateError::BadName);
        };
        let Some((target, version)) = rest.rsplit_once('-') else {
            return Err(UpdateError::BadName);
        };
        if target.is_empty() || version.is_empty() {
            return Err(UpdateError::BadName);
        }
        Ok(ArtifactId {
            target: target.to_string(),
            version: version.to_string(),
        })
    }

    pub fn file_name(&self) -> String {
        format!("egregore-{}-{}", self.target, self.version)
    }
}

/// Hex-encode (lowercase, no panics on any input).
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let (pairs, _rest) = text.as_bytes().as_chunks::<2>();
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        let h = (hi as char).to_digit(16)?;
        let l = (lo as char).to_digit(16)?;
        out.push(u8::try_from((h << 4) | l).unwrap_or(0));
    }
    Some(out)
}

/// The pinned release key (verifying side, hub and leaf config).
#[derive(Debug, Clone)]
pub struct ReleaseKey {
    /// None only for inputs dalek rejects (32-byte inputs never
    /// fail, but totality is the rule); a None key verifies nothing.
    key: Option<VerifyingKey>,
}

impl ReleaseKey {
    /// From 32 raw bytes (config carries hex).
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        ReleaseKey {
            key: VerifyingKey::from_bytes(bytes).ok(),
        }
    }

    /// From 64 hex chars.
    pub fn from_hex(text: &str) -> Option<Self> {
        let bytes = unhex(text)?;
        let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
        Some(Self::from_bytes(&arr))
    }

    pub fn to_hex(&self) -> String {
        match self.key.as_ref() {
            Some(key) => hex(key.as_bytes()),
            None => String::new(),
        }
    }

    /// Verify a detached signature (hex) over the artifact bytes.
    pub fn verify(&self, artifact: &[u8], signature_hex: &str) -> Result<(), UpdateError> {
        let raw = unhex(signature_hex).ok_or(UpdateError::BadSignatureHex)?;
        let sig = Signature::from_slice(&raw).map_err(|_| UpdateError::BadSignatureHex)?;
        let key = self.key.as_ref().ok_or(UpdateError::SignatureMismatch)?;
        key.verify(artifact, &sig)
            .map_err(|_| UpdateError::SignatureMismatch)
    }
}

/// The signing side (release tooling and tests).
#[derive(Debug, Clone)]
pub struct ReleaseSigner {
    key: SigningKey,
}

impl ReleaseSigner {
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut seed = [0u8; 32];
        for (slot, b) in seed.iter_mut().zip(bytes.iter()) {
            *slot = *b;
        }
        ReleaseSigner {
            key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn verifying_hex(&self) -> String {
        hex(self.key.verifying_key().as_bytes())
    }

    /// Produce the detached signature (hex) over the artifact bytes.
    pub fn sign(&self, artifact: &[u8]) -> String {
        hex(&self.key.sign(artifact).to_bytes())
    }
}

/// Verify an artifact file plus its `<name>.sig` sidecar against the
/// pinned key (the hub upload gate and the leaf pre-install gate).
pub fn verify_artifact_files(
    artifact_path: &Path,
    release_key: &ReleaseKey,
) -> Result<ArtifactId, UpdateError> {
    let file_name = artifact_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(UpdateError::BadName)?;
    let id = ArtifactId::parse(file_name)?;
    let bytes = std::fs::read(artifact_path).map_err(|e| UpdateError::Io(e.to_string()))?;
    let sig_path = artifact_path.with_extension("sig");
    // Keep the full name: `egregore-x-y.sig`, not `.sig` replacing.
    let sig_path = artifact_path
        .parent()
        .map(|dir| dir.join(format!("{file_name}.sig")))
        .unwrap_or(sig_path);
    let sig = std::fs::read_to_string(sig_path).map_err(|e| UpdateError::Io(e.to_string()))?;
    release_key.verify(&bytes, sig.trim())?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn fixture() -> (ReleaseSigner, ReleaseKey) {
        let signer = ReleaseSigner::from_bytes(&[7u8; 32]);
        let key = ReleaseKey::from_hex(&signer.verifying_hex()).unwrap();
        (signer, key)
    }

    #[test]
    fn names_round_trip() {
        let id = ArtifactId::parse("egregore-x86_64-linux-1.2.3").unwrap();
        assert_eq!(id.target, "x86_64-linux");
        assert_eq!(id.version, "1.2.3");
        assert_eq!(id.file_name(), "egregore-x86_64-linux-1.2.3");
        assert!(ArtifactId::parse("wraith-1").is_err());
        assert!(ArtifactId::parse("egregore-onlyversion").is_err());
        assert!(ArtifactId::parse("egregore-x-").is_err());
    }

    #[test]
    fn signature_round_trip_and_tamper() {
        let (signer, key) = fixture();
        let artifact = b"#!/bin/sh\nfake binary bytes\n".as_slice();
        let sig = signer.sign(artifact);
        assert!(key.verify(artifact, &sig).is_ok());
        // Tampered bytes fail verification.
        let mut tampered = artifact.to_vec();
        tampered[0] = b'X';
        assert_eq!(
            key.verify(&tampered, &sig),
            Err(UpdateError::SignatureMismatch)
        );
        // A different key rejects the valid signature too.
        let other =
            ReleaseKey::from_hex(&ReleaseSigner::from_bytes(&[9u8; 32]).verifying_hex()).unwrap();
        assert_eq!(
            other.verify(artifact, &sig),
            Err(UpdateError::SignatureMismatch)
        );
        // Malformed signature hex.
        assert_eq!(
            key.verify(artifact, "zznothex"),
            Err(UpdateError::BadSignatureHex)
        );
    }

    #[test]
    fn files_gate() {
        let dir = tempfile::tempdir().unwrap();
        let (signer, key) = fixture();
        let path = dir.path().join("egregore-aarch64-linux-0.2.0");
        let artifact = b"binary-ish";
        std::fs::write(&path, artifact).unwrap();
        std::fs::write(
            path.with_file_name("egregore-aarch64-linux-0.2.0.sig"),
            signer.sign(artifact),
        )
        .unwrap();
        let id = verify_artifact_files(&path, &key).unwrap();
        assert_eq!(id.version, "0.2.0");
        // Tamper the binary: rejected.
        std::fs::write(&path, b"binary-ish!").unwrap();
        assert_eq!(
            verify_artifact_files(&path, &key),
            Err(UpdateError::SignatureMismatch)
        );
        // Missing sidecar: rejected.
        std::fs::remove_file(path.with_file_name("egregore-aarch64-linux-0.2.0.sig")).unwrap();
        assert!(matches!(
            verify_artifact_files(&path, &key),
            Err(UpdateError::Io(_))
        ));
    }
}
