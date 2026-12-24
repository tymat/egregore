//! The hub's `authorized_keys` file: OpenSSH format, Ed25519 only, key
//! comment must equal the leaf handle (docs/ARCHITECTURE.md §8.1).
//!
//! Hot-reload: the file is re-read when its mtime changes and before
//! each new connection; malformed lines are skipped with a collected
//! warning, never fatal.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use russh::keys::{Algorithm, PublicKey};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthorizedKeysError {
    #[error("cannot read authorized_keys file `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot append to authorized_keys file `{path}`: {source}")]
    Append {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// One authorized leaf: handle (from the key comment) + public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub handle: String,
    pub key: PublicKey,
}

/// A loaded, reloadable authorized_keys file.
#[derive(Debug)]
pub struct AuthorizedKeys {
    path: PathBuf,
    entries: Vec<Entry>,
    warnings: Vec<String>,
    mtime: Option<SystemTime>,
}

impl AuthorizedKeys {
    /// Load the file; a missing file is an empty set (first boot).
    pub fn load(path: &Path) -> Result<Self, AuthorizedKeysError> {
        let mut store = Self {
            path: path.to_path_buf(),
            entries: Vec::new(),
            warnings: Vec::new(),
            mtime: None,
        };
        store.reload()?;
        Ok(store)
    }

    /// Reload if the file's mtime changed since the last load.
    /// Returns `true` when a reload happened.
    pub fn reload_if_changed(&mut self) -> Result<bool, AuthorizedKeysError> {
        let current = self.stat_mtime();
        if current == self.mtime {
            return Ok(false);
        }
        self.reload()?;
        Ok(true)
    }

    fn reload(&mut self) -> Result<(), AuthorizedKeysError> {
        self.mtime = self.stat_mtime();
        self.entries.clear();
        self.warnings.clear();
        let display = self.path.display().to_string();
        let contents = match fs::read_to_string(&self.path) {
            Ok(contents) => contents,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(source) => {
                return Err(AuthorizedKeysError::Io {
                    path: display,
                    source,
                });
            }
        };
        for (idx, raw) in contents.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match PublicKey::from_openssh(line) {
                Ok(key) => {
                    if key.algorithm() != Algorithm::Ed25519 {
                        self.warnings.push(format!(
                            "line {}: non-Ed25519 key ignored ({})",
                            idx.saturating_add(1),
                            key.algorithm()
                        ));
                        continue;
                    }
                    let handle = key.comment().trim().to_string();
                    if handle.is_empty() {
                        self.warnings.push(format!(
                            "line {}: key has no comment; the comment must be \
                             the leaf handle",
                            idx.saturating_add(1)
                        ));
                        continue;
                    }
                    self.entries.push(Entry { handle, key });
                }
                Err(err) => {
                    self.warnings.push(format!(
                        "line {}: unparseable ({err})",
                        idx.saturating_add(1)
                    ));
                }
            }
        }
        Ok(())
    }

    fn stat_mtime(&self) -> Option<SystemTime> {
        fs::metadata(&self.path)
            .and_then(|meta| meta.modified())
            .ok()
    }

    /// The handle authorized for `key`, if any. Comparison is over key
    /// *data* only — comments differ by design (the comment holds the
    /// handle).
    pub fn lookup(&self, key: &PublicKey) -> Option<&str> {
        self.entries
            .iter()
            .find(|entry| entry.key.key_data() == key.key_data())
            .map(|entry| entry.handle.as_str())
    }

    pub fn handles(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|entry| entry.handle.as_str())
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Append a public key line to an authorized_keys file, creating it
/// (0600) when absent. The comment is the leaf handle.
pub fn append(path: &Path, public: &PublicKey, handle: &str) -> Result<(), AuthorizedKeysError> {
    use std::io::Write;
    let display = path.display().to_string();
    let line = match public.to_openssh() {
        Ok(mut rendered) => {
            // Force the comment to be exactly the handle.
            let fields: Vec<&str> = rendered.split_whitespace().collect();
            let mut line = String::new();
            if let Some(algo) = fields.first() {
                line.push_str(algo);
            }
            if let Some(body) = fields.get(1) {
                line.push(' ');
                line.push_str(body);
            }
            line.push(' ');
            line.push_str(handle);
            rendered = line;
            rendered
        }
        Err(err) => {
            return Err(AuthorizedKeysError::Append {
                path: display,
                source: std::io::Error::other(err.to_string()),
            });
        }
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| AuthorizedKeysError::Append {
                path: display.clone(),
                source,
            })?;
        }
    }
    let existed = path.exists();
    let mut file = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .map_err(|source| AuthorizedKeysError::Append {
            path: display.clone(),
            source,
        })?;
    if !existed {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    let mut output = String::new();
    output.push_str(&line);
    output.push('\n');
    file.write_all(output.as_bytes())
        .map_err(|source| AuthorizedKeysError::Append {
            path: display,
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostkey;

    fn write_ak(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
        use std::io::Write;
        let path = dir.join("authorized_keys");
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(body.as_bytes()).unwrap();
        path
    }

    fn real_key_line(handle: &str) -> String {
        let key = hostkey::generate();
        let body = hostkey::public_base64_of(key.public_key());
        format!("ssh-ed25519 {body} {handle}\n")
    }

    #[test]
    fn parses_valid_entries_and_ignores_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let good1 = real_key_line("leaf-a");
        let good2 = real_key_line("leaf-b");
        let path = write_ak(
            dir.path(),
            &format!("# comment\n{good1}not a key at all\n{good2}ssh-ed25519 short no-comment\n"),
        );
        let store = AuthorizedKeys::load(&path).unwrap();
        assert_eq!(store.entries().len(), 2);
        assert_eq!(
            store.warnings().len(),
            2,
            "warnings: {:?}",
            store.warnings()
        );
        let handles: Vec<&str> = store.handles().collect();
        assert!(handles.contains(&"leaf-a"));
        assert!(handles.contains(&"leaf-b"));
    }

    #[test]
    fn lookup_finds_the_handle() {
        let dir = tempfile::tempdir().unwrap();
        let key = hostkey::generate();
        let body = hostkey::public_base64_of(key.public_key());
        let path = write_ak(dir.path(), &format!("ssh-ed25519 {body} shellbox1\n"));
        let store = AuthorizedKeys::load(&path).unwrap();
        assert_eq!(store.lookup(key.public_key()), Some("shellbox1"));
        assert_eq!(store.lookup(hostkey::generate().public_key()), None);
    }

    #[test]
    fn hot_reload_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_ak(dir.path(), &real_key_line("leaf-a"));
        let mut store = AuthorizedKeys::load(&path).unwrap();
        assert_eq!(store.entries().len(), 1);
        assert!(!store.reload_if_changed().unwrap());

        // Bump mtime with a new entry.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let second = real_key_line("leaf-b");
        use std::io::Write;
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(second.as_bytes()).unwrap();
        drop(file);

        assert!(store.reload_if_changed().unwrap());
        assert_eq!(store.entries().len(), 2);
    }

    #[test]
    fn missing_file_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let store = AuthorizedKeys::load(&dir.path().join("nonexistent")).unwrap();
        assert!(store.entries().is_empty());
    }

    #[test]
    fn append_then_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ak");
        let key = hostkey::generate();
        append(&path, key.public_key(), "newleaf").unwrap();
        let store = AuthorizedKeys::load(&path).unwrap();
        assert_eq!(store.lookup(key.public_key()), Some("newleaf"));
    }
}
