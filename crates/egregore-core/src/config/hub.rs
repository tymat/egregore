//! Hub configuration schema — docs/ARCHITECTURE.md §15.2.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

/// Default hub SSH listener port.
pub const DEFAULT_SSH_PORT: u16 = 4488;
/// Default web (TLS management) listener port.
pub const DEFAULT_WEB_PORT: u16 = 8443;
/// Default state store file name (relative to the working directory).
pub const DEFAULT_STATE_PATH: &str = "egregore-state.bin";

/// This hub's identity and SSH listener.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HubListener {
    /// The hub's handle in the net.
    pub name: String,
    /// Host advertised to leaves.
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// Path to the OpenSSH-format authorized_keys file (hot-reloaded).
    pub authorized_keys_path: PathBuf,
}

fn default_ssh_port() -> u16 {
    DEFAULT_SSH_PORT
}

/// A TLS listener address.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListenAddr {
    #[serde(default = "default_bind_addr")]
    pub addr: String,
    #[serde(default = "default_web_port")]
    pub port: u16,
}

fn default_bind_addr() -> String {
    "0.0.0.0".to_string()
}

fn default_web_port() -> u16 {
    DEFAULT_WEB_PORT
}

impl Default for ListenAddr {
    fn default() -> Self {
        Self {
            addr: default_bind_addr(),
            port: default_web_port(),
        }
    }
}

/// TLS material for the management plane (fullchain cert + key).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebTls {
    /// Fullchain PEM (leaf + intermediates).
    pub cert: PathBuf,
    /// Private key PEM; enforced 0600 by the web plane at load time.
    pub key: PathBuf,
}

/// State store configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StateConfig {
    #[serde(default = "default_state_path")]
    pub path: PathBuf,
    /// Reference to the master secret (e.g. `env:EGREGORE_MASTER_SECRET`).
    #[serde(default)]
    pub master_secret_ref: Option<String>,
}

fn default_state_path() -> PathBuf {
    PathBuf::from(DEFAULT_STATE_PATH)
}

impl Default for StateConfig {
    fn default() -> Self {
        Self {
            path: default_state_path(),
            master_secret_ref: None,
        }
    }
}

/// The hub configuration document.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HubConfig {
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub packname: Option<String>,
    /// Plaintext master-admin password — permitted only in a `0600`
    /// config file (enforced at load).
    #[serde(default)]
    pub master_password: Option<String>,
    /// Argon2id PHC string (via `egregore hash-password`). Exactly one
    /// of `master_password` / `master_password_hash` must be present.
    #[serde(default)]
    pub master_password_hash: Option<String>,
    /// Login identity of the master admin (e-mail).
    pub admin_email: String,
    /// Command prefix for the web console REPL and in-channel commands.
    #[serde(default = "default_dccprefix")]
    pub dccprefix: char,
    pub hubs: HubListener,
    #[serde(default)]
    pub web_listen: ListenAddr,
    #[serde(default)]
    pub web_tls: Option<WebTls>,
    #[serde(default)]
    pub state: StateConfig,
    /// Fleet updates (§14): the pinned Ed25519 release verifying key
    /// (64 hex chars). Uploads that fail verification are rejected.
    #[serde(default)]
    pub release_key: Option<String>,
    /// Where verified artifacts live (default: <state dir>/artifacts).
    #[serde(default)]
    pub artifacts_dir: Option<PathBuf>,
    /// Serve /metrics (Prometheus text) on the web listener.
    /// Flag-gated: off unless explicitly enabled.
    #[serde(default)]
    pub metrics_enabled: Option<bool>,
}

fn default_dccprefix() -> char {
    '.'
}

impl HubConfig {
    /// Parse a hub config from a JSON string (no file-system or
    /// identity checks — those live in [`super::loader::load`]).
    pub fn from_json_str(json: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_json::from_str(json).map_err(|e| ConfigError::Parse {
            path: "<memory>".to_string(),
            source: e,
        })?;
        let mut cfg = cfg;
        cfg.normalize();
        cfg.validate("<memory>")?;
        Ok(cfg)
    }

    /// Case-normalize mutable fields (e-mail is stored lowercased).
    pub fn normalize(&mut self) {
        self.admin_email = self.admin_email.trim().to_lowercase();
    }

    /// Validate semantic constraints beyond the JSON shape.
    pub fn validate(&self, path: &str) -> Result<(), ConfigError> {
        let invalid = |field: &str, reason: String| ConfigError::Invalid {
            path: path.to_string(),
            field: field.to_string(),
            reason,
        };

        match (&self.master_password, &self.master_password_hash) {
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "master_password",
                    "master_password and master_password_hash are mutually \
                     exclusive; provide exactly one"
                        .into(),
                ));
            }
            (None, None) => {
                return Err(invalid(
                    "master_password",
                    "one of master_password or master_password_hash is \
                     required"
                        .into(),
                ));
            }
            _ => {}
        }
        if let Some(hash) = &self.master_password_hash {
            if !hash.starts_with("$argon2") {
                return Err(invalid(
                    "master_password_hash",
                    "must be an Argon2 PHC string as produced by \
                     `egregore hash-password`"
                        .into(),
                ));
            }
        }
        if let Some(password) = &self.master_password {
            if password.is_empty() {
                return Err(invalid("master_password", "must not be empty".into()));
            }
        }

        let (local, domain) = match self.admin_email.split_once('@') {
            Some(parts) => parts,
            None => {
                return Err(invalid(
                    "admin_email",
                    "must be an e-mail address (local@domain)".into(),
                ));
            }
        };
        if local.is_empty() || domain.is_empty() {
            return Err(invalid(
                "admin_email",
                "local and domain parts must not be empty".into(),
            ));
        }

        if self.dccprefix.is_alphanumeric() {
            return Err(invalid(
                "dccprefix",
                "must not be alphanumeric (it would collide with command \
                 words and nicks)"
                    .into(),
            ));
        }

        if self.hubs.name.trim().is_empty() {
            return Err(invalid("hubs.name", "must not be empty".into()));
        }
        if self.hubs.host.trim().is_empty() || self.hubs.host.chars().any(char::is_whitespace) {
            return Err(invalid(
                "hubs.host",
                "must be a non-empty host without whitespace".into(),
            ));
        }
        if self.hubs.authorized_keys_path.as_os_str().is_empty() {
            return Err(invalid(
                "hubs.authorized_keys_path",
                "must not be empty".into(),
            ));
        }

        if let Some(tls) = &self.web_tls {
            if tls.cert.as_os_str().is_empty() || tls.key.as_os_str().is_empty() {
                return Err(invalid(
                    "web_tls",
                    "both cert and key paths are required when web_tls is \
                     present"
                        .into(),
                ));
            }
        }

        if self.state.path.as_os_str().is_empty() {
            return Err(invalid("state.path", "must not be empty".into()));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_hub_json(password_field: &str) -> String {
        format!(
            r#"{{
              "packname": "mypack",
              {password_field},
              "admin_email": "Admin@Example.NET",
              "dccprefix": ".",
              "hubs": {{
                "name": "hub1",
                "host": "host01-roubaix.aces.global",
                "port": 4488,
                "authorized_keys_path": "/etc/egregore/authorized_keys"
              }}
            }}"#
        )
    }

    #[test]
    fn parses_and_normalizes() {
        let cfg =
            HubConfig::from_json_str(&minimal_hub_json("\"master_password\": \"pw\"")).unwrap();
        assert_eq!(cfg.admin_email, "admin@example.net");
        assert_eq!(cfg.hubs.port, 4488);
        assert_eq!(cfg.web_listen.port, DEFAULT_WEB_PORT);
        assert_eq!(cfg.state.path, PathBuf::from(DEFAULT_STATE_PATH));
    }

    #[test]
    fn hash_form_accepted_plain_rejected_together() {
        let hash = format!(
            "\"master_password_hash\": \"{}\"",
            "$argon2id$v=19$m=65536,t=3,p=1$ c2FsdA $hash"
        );
        assert!(HubConfig::from_json_str(&minimal_hub_json(&hash)).is_ok());

        let both = "\"master_password\": \"x\", \
                     \"master_password_hash\": \"$argon2id$phc\""
            .to_string();
        assert!(HubConfig::from_json_str(&minimal_hub_json(&both))
            .unwrap_err()
            .to_string()
            .contains("mutually exclusive"));
    }

    #[test]
    fn rejects_missing_credentials() {
        let neither = r#"{
          "packname": "mypack",
          "admin_email": "admin@example.net",
          "hubs": {
            "name": "hub1", "host": "h", "authorized_keys_path": "/ak"
          }
        }"#;
        let err = HubConfig::from_json_str(neither).unwrap_err();
        assert!(
            err.to_string().contains("one of master_password"),
            "got: {err}"
        );
    }

    #[test]
    fn rejects_bad_email_and_prefix() {
        let bad_email = minimal_hub_json("\"master_password\": \"pw\"")
            .replace("Admin@Example.NET", "not-an-email");
        assert!(HubConfig::from_json_str(&bad_email).is_err());

        let bad_prefix = minimal_hub_json("\"master_password\": \"pw\"")
            .replace("\"dccprefix\": \".\"", "\"dccprefix\": \"x\"");
        let err = HubConfig::from_json_str(&bad_prefix).unwrap_err();
        assert!(err.to_string().contains("alphanumeric"), "got: {err}");
    }

    #[test]
    fn ssh_port_defaults() {
        let json = minimal_hub_json("\"master_password\": \"pw\"")
            .replace(",\n                \"port\": 4488", "");
        let cfg = HubConfig::from_json_str(&json).unwrap();
        assert_eq!(cfg.hubs.port, DEFAULT_SSH_PORT);
    }
}
