//! Hub host key management (docs/ARCHITECTURE.md §15.2): generated on
//! first start, `0600`, stable thereafter.

use std::fs;
use std::io::Write;
use std::path::Path;

use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HostKeyError {
    #[error("cannot access host key file `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("host key file `{path}` is not a valid OpenSSH private key: {source}")]
    Parse {
        path: String,
        #[source]
        source: russh::keys::ssh_key::Error,
    },
    #[error("host key file `{path}` holds a {algorithm} key; Ed25519 is required")]
    WrongAlgorithm { path: String, algorithm: String },
    #[error("host key file `{path}` has mode {mode:o}; 0600 is required")]
    Permissions { path: String, mode: u32 },
}

/// Load the host key from `path`, generating and persisting a fresh
/// Ed25519 key (mode 0600) when the file does not exist.
pub fn load_or_generate(path: &Path) -> Result<PrivateKey, HostKeyError> {
    if path.exists() {
        return load(path);
    }
    let key = generate();
    save(path, &key)?;
    Ok(key)
}

/// Generate a fresh Ed25519 SSH private key.
pub fn generate() -> PrivateKey {
    // Random key generation cannot fail in any actionable way; on the
    // theoretical error path we retry rather than propagate a crypto
    // RNG failure into caller logic.
    loop {
        let mut rng = rand::thread_rng();
        match PrivateKey::random(&mut rng, Algorithm::Ed25519) {
            Ok(key) => return key,
            Err(_) => continue,
        }
    }
}

/// Load and validate an existing host key file (Ed25519, 0600).
pub fn load(path: &Path) -> Result<PrivateKey, HostKeyError> {
    let display = path.display().to_string();
    enforce_mode_0600(path, &display)?;
    let pem = fs::read_to_string(path).map_err(|source| HostKeyError::Io {
        path: display.clone(),
        source,
    })?;
    let key = PrivateKey::from_openssh(&pem).map_err(|source| HostKeyError::Parse {
        path: display.clone(),
        source,
    })?;
    if key.algorithm() != Algorithm::Ed25519 {
        return Err(HostKeyError::WrongAlgorithm {
            path: display,
            algorithm: key.algorithm().to_string(),
        });
    }
    Ok(key)
}

/// Persist a private key atomically with mode 0600.
pub fn save(path: &Path, key: &PrivateKey) -> Result<(), HostKeyError> {
    let display = path.display().to_string();
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|source| HostKeyError::Parse {
            path: display.clone(),
            source,
        })?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| HostKeyError::Io {
                path: display.clone(),
                source,
            })?;
        }
    }
    let tmp = path.with_extension("tmp");
    let mut file = fs::File::create(&tmp).map_err(|source| HostKeyError::Io {
        path: display.clone(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(source) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp);
            return Err(HostKeyError::Io {
                path: display,
                source,
            });
        }
    }
    if let Err(source) = file.write_all(pem.as_bytes()) {
        let _ = fs::remove_file(&tmp);
        return Err(HostKeyError::Io {
            path: display,
            source,
        });
    }
    if let Err(source) = file.sync_all() {
        let _ = fs::remove_file(&tmp);
        return Err(HostKeyError::Io {
            path: display,
            source,
        });
    }
    drop(file);
    fs::rename(&tmp, path).map_err(|source| HostKeyError::Io {
        path: display,
        source,
    })
}

/// The bare base64 body of a key's OpenSSH representation — the form
/// leaf configs pin as `hostkey` and the startup banner prints.
pub fn public_key_base64(key: &PrivateKey) -> String {
    public_base64_of(key.public_key())
}

/// Extract the base64 body from any `PublicKey`.
pub fn public_base64_of(public: &russh::keys::PublicKey) -> String {
    match public.to_openssh() {
        Ok(line) => line
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_string(),
        Err(_) => String::new(),
    }
}

fn enforce_mode_0600(path: &Path, display: &str) -> Result<(), HostKeyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path).map_err(|source| HostKeyError::Io {
            path: display.to_string(),
            source,
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(HostKeyError::Permissions {
                path: display.to_string(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, display);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_ed25519_and_roundtrips_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hostkey.ed25519");

        let key = load_or_generate(&path).unwrap();
        assert_eq!(key.algorithm(), Algorithm::Ed25519);
        assert!(path.exists());

        let reloaded = load_or_generate(&path).unwrap();
        assert_eq!(
            public_key_base64(&key),
            public_key_base64(&reloaded),
            "host key must be stable across restarts"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_wrong_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hostkey.ed25519");
        let key = generate();
        save(&path, &key).unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = load(&path).unwrap_err();
        assert!(err.to_string().contains("0600"), "got: {err}");
    }

    #[test]
    fn base64_extraction() {
        let key = generate();
        let b64 = public_key_base64(&key);
        assert!(!b64.is_empty());
        assert!(!b64.contains(' '), "must be the bare base64 body");
    }
}
