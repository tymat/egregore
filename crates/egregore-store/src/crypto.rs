//! Encryption at rest (docs/ARCHITECTURE.md §9.2, §10.3): AES-256-GCM
//! with a data key derived from the configured master secret via
//! HKDF-SHA256. The envelope header is authenticated as AAD, so the
//! schema version and magic cannot be tampered with.

use aes_gcm::aead::{Aead, AeadCore, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

/// Envelope magic (`EGST` = EGregore STate).
const MAGIC: [u8; 4] = *b"EGST";

/// HKDF salt domain separator (rotating this invalidates every state
/// file — only do it deliberately, alongside a migration).
const HKDF_SALT: &[u8] = b"egregore-state-at-rest-v1";

/// HKDF info string for the AES-256 data key.
const HKDF_INFO: &[u8] = b"aes-256-gcm/state";

/// Nonce length (AES-GCM standard).
const NONCE_LEN: usize = 12;

/// Errors from sealing/opening state at rest. All recoverable as
/// data; none ever panic.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SealError {
    #[error("data too large for a single AES-GCM seal")]
    TooLarge,
    #[error("not an egregore state blob (bad magic)")]
    BadMagic,
    #[error("state blob truncated")]
    Truncated,
    #[error("decryption failed (wrong master secret or corrupt file)")]
    OpenFailed,
    #[error("I/O: {0}")]
    Io(String),
}

/// Derive the 32-byte AES-256 data key from the master secret.
pub fn derive_key(master_secret: &str) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), master_secret.as_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    // HKDF-SHA256 expand to 32 bytes is infallible by construction.
    let _ = hk.expand(HKDF_INFO, key.as_mut());
    key
}

/// Resolve a configured secret reference (`env:NAME`) to the secret.
pub fn resolve_secret_ref(reference: &str) -> Result<Zeroizing<String>, String> {
    match reference.strip_prefix("env:") {
        Some(name) if !name.is_empty() => std::env::var(name)
            .map(Zeroizing::new)
            .map_err(|_| format!("environment variable `{name}` (master secret) is not set")),
        _ => Err(format!(
            "unsupported master-secret reference `{reference}` — \
             expected `env:NAME`"
        )),
    }
}

/// Encrypt `plaintext` (the serialized state) with the derived key.
/// Envelope: `EGST | schema_version u32 BE | nonce | ciphertext+tag`.
/// `schema_version` is authenticated (part of the AAD).
pub fn seal(plaintext: &[u8], schema_version: u32, key: &[u8; 32]) -> Result<Vec<u8>, SealError> {
    const HEADER_LEN: usize = MAGIC.len() + 4 + NONCE_LEN;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Aes256Gcm::generate_nonce(&mut aes_gcm::aead::OsRng);
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&schema_version.to_be_bytes());
    header.extend_from_slice(nonce.as_slice());
    let aad_len = MAGIC.len().saturating_add(4);
    let payload = Payload {
        msg: plaintext,
        aad: header.get(..aad_len).unwrap_or(&[]),
    };
    let ciphertext = cipher
        .encrypt(&nonce, payload)
        .map_err(|_| SealError::TooLarge)?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

/// Open a sealed envelope. Returns `(plaintext, schema_version)`.
pub fn open(envelope: &[u8], key: &[u8; 32]) -> Result<(Vec<u8>, u32), SealError> {
    const MIN_LEN: usize = MAGIC.len() + 4 + NONCE_LEN;
    let nonce_start = MAGIC.len().saturating_add(4);
    if envelope.len() < MIN_LEN {
        return Err(SealError::Truncated);
    }
    if envelope.get(..MAGIC.len()).unwrap_or(&[]) != MAGIC {
        return Err(SealError::BadMagic);
    }
    let version = u32::from_be_bytes([
        *envelope.get(4).unwrap_or(&0),
        *envelope.get(5).unwrap_or(&0),
        *envelope.get(6).unwrap_or(&0),
        *envelope.get(7).unwrap_or(&0),
    ]);
    let nonce = Nonce::from_slice(
        envelope
            .get(nonce_start..nonce_start.saturating_add(NONCE_LEN))
            .ok_or(SealError::Truncated)?,
    );
    let ciphertext = envelope
        .get(nonce_start.saturating_add(NONCE_LEN)..)
        .ok_or(SealError::Truncated)?;
    let aad = envelope.get(..nonce_start).ok_or(SealError::Truncated)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| SealError::OpenFailed)?;
    Ok((plaintext, version))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let key = derive_key("unit-test-secret");
        let sealed = seal(b"state-bytes-v1", 7, &key).expect("seal");
        let (plain, version) = open(&sealed, &key).expect("open");
        assert_eq!(plain, b"state-bytes-v1");
        assert_eq!(version, 7);
    }

    #[test]
    fn wrong_secret_fails() {
        let key = derive_key("secret-one");
        let sealed = seal(b"state", 1, &key).expect("seal");
        let other = derive_key("secret-two");
        assert_eq!(open(&sealed, &other), Err(SealError::OpenFailed));
    }

    #[test]
    fn tampered_header_and_body_fail() {
        let key = derive_key("secret");
        let mut sealed = seal(b"state", 1, &key).expect("seal");
        // Flip a version byte (AAD) — must fail even though the
        // ciphertext is intact.
        let saved = sealed[5];
        sealed[5] = saved.wrapping_add(1);
        assert_eq!(open(&sealed, &key), Err(SealError::OpenFailed));
        // Flip a ciphertext byte.
        let mut sealed = seal(b"state", 1, &key).expect("seal");
        let last = sealed.len().saturating_sub(1);
        sealed[last] = sealed[last].wrapping_add(1);
        assert_eq!(open(&sealed, &key), Err(SealError::OpenFailed));
    }

    #[test]
    fn garbage_input_never_panics() {
        let key = derive_key("secret");
        // Deterministic random garbage (xorshift), mirroring core's
        // stress harness; the fuzz target covers this too.
        let mut state: u64 = 0x5eed_1234;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        for _ in 0..10_000 {
            let len = (next() % 512) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (next() & 0xff) as u8).collect();
            let _ = open(&bytes, &key);
        }
        // Truncations of a valid envelope.
        let sealed = seal(b"some state", 1, &key).expect("seal");
        for end in 0..sealed.len() {
            let _ = open(&sealed[..end], &key);
        }
        assert_eq!(open(&sealed[..4], &key), Err(SealError::Truncated));
    }

    #[test]
    fn secret_ref_resolution() {
        // Valid env form (distinct name to avoid cross-test races).
        std::env::set_var("EGREGORE_TEST_SECRET_XYZ", "s3cret");
        let resolved = resolve_secret_ref("env:EGREGORE_TEST_SECRET_XYZ");
        assert!(
            matches!(&resolved, Ok(secret) if secret.as_str() == "s3cret"),
            "got {resolved:?}"
        );
        assert!(resolve_secret_ref("env:EGREGORE_TEST_UNSET_XYZ").is_err());
        assert!(resolve_secret_ref("file:/etc/shadow").is_err());
        assert!(resolve_secret_ref("env:").is_err());
    }
}
