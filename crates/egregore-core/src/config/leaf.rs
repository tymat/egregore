//! Leaf (member bot) configuration schema — docs/ARCHITECTURE.md §15.1.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

use super::{de_servers, de_servers_opt, ServerEntry};

/// Maximum length of a bot nick (wraith parity).
pub const MAX_NICK_LEN: usize = 30;

/// Default hub SSH port (leaf side reference).
pub const DEFAULT_HUB_PORT: u16 = 4488;

/// An entry in the leaf's ordered hub failover list.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HubRef {
    pub host: String,
    #[serde(default = "default_hub_port")]
    pub port: u16,
    /// The hub's pinned Ed25519 public key (base64). Required — no
    /// trust-on-first-use.
    pub hostkey: String,
}

fn default_hub_port() -> u16 {
    DEFAULT_HUB_PORT
}

/// One bot declaration: the launcher runs one supervised child process
/// per entry.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BotEntry {
    pub nick: String,
    /// vhost bound for outbound IRC; a leading `+` selects IPv6
    /// (wraith convention).
    #[serde(default)]
    pub host: Option<String>,
    /// Per-bot IRC realname; falls back to the runtime `realname`
    /// setting when omitted.
    #[serde(default)]
    pub ircname: Option<String>,
    /// Per-bot override of the shared server pool.
    #[serde(default, deserialize_with = "de_servers_opt")]
    pub servers: Option<Vec<ServerEntry>>,
    /// Force the address family for this bot's servers (wraith
    /// `net.v6` parity): true = IPv6 only, false = IPv4 only,
    /// absent = resolver order. Entries with an explicit family
    /// scheme (`irc6://` etc.) keep theirs.
    #[serde(default)]
    pub ipv6: Option<bool>,
}

/// The leaf configuration document.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeafConfig {
    #[serde(default)]
    pub uid: Option<u32>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub homedir: Option<PathBuf>,
    #[serde(default)]
    pub portmin: Option<u16>,
    #[serde(default)]
    pub portmax: Option<u16>,
    /// Default IRC server pool shared by every bot in the file.
    #[serde(default, deserialize_with = "de_servers")]
    pub servers: Vec<ServerEntry>,
    /// Inline OpenSSH-format Ed25519 private key (JSON string). Exactly
    /// one of `privkey` / `privkey_path` must be present.
    #[serde(default)]
    pub privkey: Option<String>,
    #[serde(default)]
    pub privkey_path: Option<PathBuf>,
    /// The leaf's handle: the identity authorized_keys maps its key to
    /// (comment field). Defaults to the host's short hostname at
    /// runtime when omitted.
    #[serde(default)]
    pub handle: Option<String>,
    /// Ordered hub failover list; must be non-empty.
    pub hubs: Vec<HubRef>,
    /// Fleet updates (§14): the pinned Ed25519 release verifying key
    /// (64 hex chars). Artifacts failing verification are discarded
    /// with the running version untouched.
    #[serde(default)]
    pub release_key: Option<String>,
    /// Bots to launch; must be non-empty with unique nicks.
    pub bots: Vec<BotEntry>,
}

impl LeafConfig {
    /// Parse a leaf config from a JSON string (no file-system or
    /// identity checks — those live in [`super::loader::load`]).
    pub fn from_json_str(json: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_json::from_str(json).map_err(|e| ConfigError::Parse {
            path: "<memory>".to_string(),
            source: e,
        })?;
        cfg.validate("<memory>")?;
        Ok(cfg)
    }

    /// Validate semantic constraints beyond the JSON shape.
    pub fn validate(&self, path: &str) -> Result<(), ConfigError> {
        let invalid = |field: &str, reason: String| ConfigError::Invalid {
            path: path.to_string(),
            field: field.to_string(),
            reason,
        };

        if let Some(handle) = &self.handle {
            if handle.trim().is_empty()
                || handle.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(invalid(
                    "handle",
                    "must be a non-empty name without whitespace".into(),
                ));
            }
        }

        if self.hubs.is_empty() {
            return Err(invalid("hubs", "at least one hub is required".into()));
        }
        for (idx, hub) in self.hubs.iter().enumerate() {
            if hub.host.trim().is_empty() {
                return Err(invalid(
                    &format!("hubs[{idx}].host"),
                    "must not be empty".into(),
                ));
            }
            if hub.host.chars().any(char::is_whitespace) {
                return Err(invalid(
                    &format!("hubs[{idx}].host"),
                    "must not contain whitespace".into(),
                ));
            }
            if !is_plausible_ed25519_base64(&hub.hostkey) {
                return Err(invalid(
                    &format!("hubs[{idx}].hostkey"),
                    "must be the base64 part of an Ed25519 public key \
                     (as in `ssh-ed25519 <base64>`)"
                        .into(),
                ));
            }
        }

        match (&self.privkey, &self.privkey_path) {
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "privkey",
                    "privkey and privkey_path are mutually exclusive; provide \
                     exactly one"
                        .into(),
                ));
            }
            (None, None) => {
                return Err(invalid(
                    "privkey",
                    "one of privkey or privkey_path is required".into(),
                ));
            }
            _ => {}
        }
        if let Some(privkey) = &self.privkey {
            validate_privkey_structure(privkey).map_err(|reason| invalid("privkey", reason))?;
        }

        if let (Some(portmin), Some(portmax)) = (self.portmin, self.portmax) {
            if portmin == 0 || portmax == 0 {
                return Err(invalid(
                    "portmin",
                    "port bounds must be between 1 and 65535".into(),
                ));
            }
            if portmin > portmax {
                return Err(invalid(
                    "portmin",
                    format!("portmin ({portmin}) must not exceed portmax ({portmax})"),
                ));
            }
        }

        if self.bots.is_empty() {
            return Err(invalid("bots", "at least one bot is required".into()));
        }
        for (idx, bot) in self.bots.iter().enumerate() {
            let nick_len = bot.nick.chars().count();
            if bot.nick.is_empty() || nick_len > MAX_NICK_LEN {
                return Err(invalid(
                    &format!("bots[{idx}].nick"),
                    format!("must be 1..={MAX_NICK_LEN} characters"),
                ));
            }
            if bot
                .nick
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(invalid(
                    &format!("bots[{idx}].nick"),
                    "must not contain whitespace or control characters".into(),
                ));
            }
            if let Some(host) = &bot.host {
                if host.trim().is_empty() {
                    return Err(invalid(
                        &format!("bots[{idx}].host"),
                        "must not be empty when present".into(),
                    ));
                }
            }
        }
        // IRC nicks are case-insensitive: uniqueness is checked
        // case-insensitively.
        let mut seen_nicks = std::collections::HashSet::new();
        for bot in &self.bots {
            if !seen_nicks.insert(bot.nick.to_lowercase()) {
                return Err(invalid(
                    "bots",
                    format!(
                        "nick `{}` is declared more than once (nicks are \
                         case-insensitive and must be unique)",
                        bot.nick
                    ),
                ));
            }
        }

        Ok(())
    }

    /// Case-insensitive bot lookup used by `--bot <nick>` child mode.
    pub fn select_bot(&self, nick: &str) -> Option<&BotEntry> {
        self.bots
            .iter()
            .find(|bot| bot.nick.eq_ignore_ascii_case(nick))
    }
}

/// Structural sanity check for an inline private key.
///
/// Full key parsing happens in the SSH transport layer; here we only
/// reject the classic mistake of pasting a *public* key and require the
/// OpenSSH private-key armor.
fn validate_privkey_structure(privkey: &str) -> Result<(), String> {
    let trimmed = privkey.trim_start();
    if trimmed.starts_with("ssh-") || trimmed.starts_with("ecdsa-") {
        return Err(
            "this looks like a PUBLIC key (`ssh-...`); privkey must hold the \
             OpenSSH-format private key"
                .to_string(),
        );
    }
    if !privkey.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
        return Err(
            "missing `-----BEGIN OPENSSH PRIVATE KEY-----` armor; privkey \
             must be a complete OpenSSH-format Ed25519 private key"
                .to_string(),
        );
    }
    if !privkey.contains("-----END OPENSSH PRIVATE KEY-----") {
        return Err(
            "missing `-----END OPENSSH PRIVATE KEY-----` armor; the key \
             appears truncated"
                .to_string(),
        );
    }
    Ok(())
}

/// Loose structural check for the base64 body of an Ed25519 public key
/// (68 base64 characters for the standard encoding). Real validation
/// happens in the SSH transport layer.
fn is_plausible_ed25519_base64(value: &str) -> bool {
    let len = value.chars().count();
    if !(40..=200).contains(&len) {
        return false;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_leaf_json() -> String {
        let key = concat!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\\n",
            "b3BlbnNzaC1rZXktdjEAAAAA\\n",
            "-----END OPENSSH PRIVATE KEY-----"
        );
        format!(
            r#"{{
              "privkey": "{key}",
              "hubs": [{{ "host": "hub.example.net", "port": 4488,
                          "hostkey": "{}" }}],
              "bots": [{{ "nick": "rewound" }}]
            }}"#,
            "A".repeat(68)
        )
    }

    #[test]
    fn parses_minimal_leaf() {
        let cfg = LeafConfig::from_json_str(&minimal_leaf_json()).unwrap();
        assert_eq!(cfg.bots.len(), 1);
        assert_eq!(cfg.bots.first().map(|b| b.nick.as_str()), Some("rewound"));
        assert_eq!(cfg.hubs.first().map(|h| h.port), Some(4488));
        assert!(cfg.servers.is_empty());
    }

    #[test]
    fn hub_port_defaults_to_4488() {
        let json = minimal_leaf_json().replace(", \"port\": 4488", "");
        let cfg = LeafConfig::from_json_str(&json).unwrap();
        assert_eq!(cfg.hubs.first().map(|h| h.port), Some(DEFAULT_HUB_PORT));
    }

    #[test]
    fn rejects_unknown_field() {
        let json = minimal_leaf_json().replace("{\n", "{\n  \"bogus\": 1,\n");
        let err = LeafConfig::from_json_str(&json).unwrap_err();
        assert!(err.to_string().contains("bogus"), "got: {err}");
    }

    #[test]
    fn rejects_privkey_xor_violations() {
        let both = minimal_leaf_json().replace(
            "\"privkey\":",
            "\"privkey_path\": \"/keys/k\", \"privkey\":",
        );
        assert!(LeafConfig::from_json_str(&both)
            .unwrap_err()
            .to_string()
            .contains("mutually exclusive"));

        let neither = minimal_leaf_json();
        let neither = neither.replace(
            &format!(
                "\"privkey\": \"{}\"",
                concat!(
                    "-----BEGIN OPENSSH PRIVATE KEY-----\\n",
                    "b3BlbnNzaC1rZXktdjEAAAAA\\n",
                    "-----END OPENSSH PRIVATE KEY-----"
                )
            ),
            "\"privkey_path\": null",
        );
        // privkey absent AND privkey_path null -> violation
        let neither = neither.replace("\"privkey_path\": null,", "");
        assert!(LeafConfig::from_json_str(&neither).is_err());
    }

    #[test]
    fn rejects_public_key_in_privkey() {
        let json = minimal_leaf_json().replace(
            concat!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\\n",
                "b3BlbnNzaC1rZXktdjEAAAAA\\n",
                "-----END OPENSSH PRIVATE KEY-----"
            ),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE8s user@host",
        );
        let err = LeafConfig::from_json_str(&json).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("PUBLIC"), "got: {msg}");
    }

    #[test]
    fn rejects_duplicate_nicks_case_insensitively() {
        let json = minimal_leaf_json().replace(
            "{ \"nick\": \"rewound\" }",
            "{ \"nick\": \"rewound\" }, { \"nick\": \"Rewound\" }",
        );
        let err = LeafConfig::from_json_str(&json).unwrap_err();
        assert!(err.to_string().contains("more than once"), "got: {err}");
    }

    #[test]
    fn rejects_bad_hostkey_and_empty_hubs() {
        let short_key = minimal_leaf_json().replace(&"A".repeat(68), "abc");
        assert!(LeafConfig::from_json_str(&short_key).is_err());

        let privkey = concat!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\\n",
            "b3BlbnNzaC1rZXktdjEAAAAA\\n",
            "-----END OPENSSH PRIVATE KEY-----"
        );
        let no_hubs = format!(
            r#"{{"privkey": "{privkey}", "hubs": [],
                "bots": [{{"nick": "rewound"}}]}}"#
        );
        let err = LeafConfig::from_json_str(&no_hubs).unwrap_err();
        assert!(err.to_string().contains("at least one hub"), "got: {err}");
    }

    #[test]
    fn rejects_port_range_violations() {
        let json = minimal_leaf_json().replace(
            "\"privkey\":",
            "\"portmin\": 64100, \"portmax\": 64000, \"privkey\":",
        );
        let err = LeafConfig::from_json_str(&json).unwrap_err();
        assert!(err.to_string().contains("must not exceed"), "got: {err}");
    }

    #[test]
    fn server_list_parses_with_index_context() {
        let json = minimal_leaf_json().replace(
            "\"privkey\":",
            "\"servers\": [\"efnet.port80.se\", \"not a server\"], \"privkey\":",
        );
        let err = LeafConfig::from_json_str(&json).unwrap_err();
        assert!(err.to_string().contains("servers[1]"), "got: {err}");
    }

    #[test]
    fn per_bot_servers_override() {
        let json = minimal_leaf_json().replace(
            "{ \"nick\": \"rewound\" }",
            "{ \"nick\": \"rewound\", \"servers\": [\"ircs://[2001:db8::1]\"] }",
        );
        let cfg = LeafConfig::from_json_str(&json).unwrap();
        let bot = cfg.select_bot("REWOUND").unwrap();
        let servers = bot.servers.as_deref().unwrap_or(&[]);
        assert_eq!(servers.first().map(|s| s.port), Some(6697));
    }
}
