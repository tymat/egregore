//! Config loading: file I/O, role inference, permission and identity
//! enforcement (docs/ARCHITECTURE.md §15, §10.4).

use std::fs;
use std::path::Path;

use crate::error::ConfigError;

use super::{HubConfig, LeafConfig};

/// The loaded config, with the inferred role.
#[derive(Debug, Clone, PartialEq)]
pub enum Role {
    Hub(HubConfig),
    Leaf(LeafConfig),
}

/// Which kind of document a config file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Leaf,
    Hub,
}

/// Field names that only a hub config carries.
const HUB_MARKERS: [&str; 8] = [
    "packname",
    "master_password",
    "master_password_hash",
    "admin_email",
    "dccprefix",
    "authorized_keys_path",
    "web_listen",
    "web_tls",
];

/// Load, infer the role of, validate, and permission/identity-check a
/// config file. Total function: any input yields a typed error.
pub fn load(path: &Path) -> Result<Role, ConfigError> {
    let display = path.display().to_string();
    let bytes = fs::read(path).map_err(|source| ConfigError::Io {
        path: display.clone(),
        source,
    })?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|source| ConfigError::Parse {
            path: display.clone(),
            source,
        })?;

    match infer_kind(&value) {
        Ok(Kind::Leaf) => {
            let cfg: LeafConfig =
                serde_json::from_value(value).map_err(|source| ConfigError::Parse {
                    path: display.clone(),
                    source,
                })?;
            cfg.validate(&display)?;
            if cfg.privkey.is_some() {
                enforce_mode_0600(path, &display)?;
            }
            enforce_identity(cfg.uid, cfg.username.as_deref(), &display)?;
            Ok(Role::Leaf(cfg))
        }
        Ok(Kind::Hub) => {
            let mut cfg: HubConfig =
                serde_json::from_value(value).map_err(|source| ConfigError::Parse {
                    path: display.clone(),
                    source,
                })?;
            cfg.normalize();
            cfg.validate(&display)?;
            if cfg.master_password.is_some() {
                enforce_mode_0600(path, &display)?;
            }
            enforce_identity(cfg.uid, cfg.username.as_deref(), &display)?;
            Ok(Role::Hub(cfg))
        }
        Err(reason) => Err(ConfigError::Shape {
            path: display,
            reason,
        }),
    }
}

/// Infer the document kind from its shape (docs/ARCHITECTURE.md §7.1):
/// a `bots` array makes it a leaf config; hub-only fields make it a hub
/// config; both is ambiguous; neither is unrecognized.
pub fn infer_kind(value: &serde_json::Value) -> Result<Kind, String> {
    let has_bots = value.get("bots").is_some_and(|v| v.is_array());
    let hubs_is_object = value.get("hubs").is_some_and(|v| v.is_object());
    let has_hub_marker = HUB_MARKERS.iter().any(|k| value.get(*k).is_some());

    if has_bots && (hubs_is_object || has_hub_marker) {
        return Err(
            "ambiguous config: `bots` (leaf) appears alongside hub-only \
             fields; a file is either a leaf config or a hub config \
             (docs/ARCHITECTURE.md §15)"
                .to_string(),
        );
    }
    if has_bots {
        return Ok(Kind::Leaf);
    }
    if hubs_is_object || has_hub_marker {
        return Ok(Kind::Hub);
    }
    Err(
        "unrecognized config shape: no `bots` array and no hub fields; \
         see docs/ARCHITECTURE.md §15"
            .to_string(),
    )
}

/// Enforce mode 0600 on config files that carry key material or a
/// plaintext password (docs/ARCHITECTURE.md §10.4).
fn enforce_mode_0600(path: &Path, display: &str) -> Result<(), ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path).map_err(|source| ConfigError::Io {
            path: display.to_string(),
            source,
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(ConfigError::Permissions {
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

/// Refuse root; when `uid`/`username` are configured, require they match
/// the effective identity (wraith `ERR_WRONGUID` parity).
fn enforce_identity(
    uid: Option<u32>,
    username: Option<&str>,
    _display: &str,
) -> Result<(), ConfigError> {
    #[cfg(unix)]
    {
        use nix::unistd::{Uid, User};
        let euid = Uid::effective();
        if euid.is_root() {
            return Err(ConfigError::RootRefused);
        }
        if let Some(config_uid) = uid {
            if euid.as_raw() != config_uid {
                return Err(ConfigError::UidMismatch {
                    config_uid,
                    effective_uid: euid.as_raw(),
                });
            }
        }
        if let Some(config_username) = username {
            match User::from_uid(euid) {
                Ok(Some(user)) => {
                    if user.name != config_username {
                        return Err(ConfigError::UsernameMismatch {
                            config_username: config_username.to_string(),
                            effective_username: user.name,
                        });
                    }
                }
                Ok(None) => {
                    return Err(ConfigError::IdentityLookup {
                        reason: format!("no passwd entry for effective uid {}", euid.as_raw()),
                    });
                }
                Err(err) => {
                    return Err(ConfigError::IdentityLookup {
                        reason: err.to_string(),
                    });
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (uid, username);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn infers_leaf_hub_ambiguous_unknown() {
        assert_eq!(infer_kind(&json!({"bots": [], "hubs": []})), Ok(Kind::Leaf));
        assert_eq!(
            infer_kind(&json!({"hubs": {"name": "hub1"}})),
            Ok(Kind::Hub)
        );
        assert_eq!(infer_kind(&json!({"admin_email": "a@b"})), Ok(Kind::Hub));
        assert!(infer_kind(&json!({"bots": [], "packname": "x"})).is_err());
        assert!(infer_kind(&json!({"bots": [], "hubs": {}})).is_err());
        assert!(infer_kind(&json!({"unrelated": true})).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn perms_enforced_only_with_key_material() {
        use std::os::unix::fs::PermissionsExt;

        let privkey = concat!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\\n",
            "b3BlbnNzaC1rZXktdjEAAAAA\\n",
            "-----END OPENSSH PRIVATE KEY-----"
        );
        let leaf_with_key = format!(
            r#"{{"privkey": "{privkey}",
                "hubs": [{{"host": "h", "hostkey": "{}"}}],
                "bots": [{{"nick": "a"}}]}}"#,
            "A".repeat(68)
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("leaf.json");

        // 0644 with inline key material -> Permissions error.
        fs::write(&path, &leaf_with_key).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = load(&path).unwrap_err();
        assert!(err.to_string().contains("0600"), "got: {err}");

        // 0600 -> loads — unless we ARE root, in which case the
        // loader refuses by design (bots never run as root; the
        // runtime containers use a dedicated user).
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        #[cfg(unix)]
        if nix::unistd::Uid::effective().is_root() {
            assert!(matches!(load(&path), Err(ConfigError::RootRefused)));
        } else {
            assert!(matches!(load(&path), Ok(Role::Leaf(_))));
        }
        #[cfg(not(unix))]
        assert!(matches!(load(&path), Ok(Role::Leaf(_))));

        // A config without key material is fine at 0644.
        let hub_no_secret = r#"{
            "master_password_hash": "$argon2id$v=19$m=65536,t=3,p=1$c2FsdA$aGFzaA",
            "admin_email": "a@b.c",
            "hubs": {"name": "hub1", "host": "h",
                     "authorized_keys_path": "/ak"}
        }"#;
        fs::write(&path, hub_no_secret).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(load(&path), Ok(Role::Hub(_))));
    }
}
