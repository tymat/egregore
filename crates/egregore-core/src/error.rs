//! Typed errors for the Egregore core.
//!
//! Every fallible operation returns `Result` with one of these errors;
//! nothing in this crate panics on any input (see CONTRIBUTOR.md).

use thiserror::Error;

/// Errors raised while loading and validating configuration files.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read config file `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("config file `{path}` is not valid JSON: {source}")]
    Parse {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("config file `{path}`, field `{field}`: {reason}")]
    Invalid {
        path: String,
        field: String,
        reason: String,
    },
    #[error("config file `{path}`: {reason}")]
    Shape { path: String, reason: String },
    #[error(
        "config file `{path}` has mode {mode:o} but contains key material or a \
         plaintext password; mode 0600 is required"
    )]
    Permissions { path: String, mode: u32 },
    #[error("egregore refuses to run as root")]
    RootRefused,
    #[error("config uid {config_uid} does not match the effective uid {effective_uid}")]
    UidMismatch { config_uid: u32, effective_uid: u32 },
    #[error(
        "config username `{config_username}` does not match the effective \
         user `{effective_username}`"
    )]
    UsernameMismatch {
        config_username: String,
        effective_username: String,
    },
    #[error("cannot resolve the effective user identity: {reason}")]
    IdentityLookup { reason: String },
}

/// Errors raised when hashing or verifying passwords.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("password must not be empty")]
    EmptyPassword,
    #[error("invalid Argon2 parameters: {0}")]
    Params(String),
    #[error("password hashing failed: {0}")]
    Hash(String),
    #[error("`{0}` is not a valid Argon2 PHC string")]
    Parse(String),
    #[error("hash does not use Argon2id: `{0}`")]
    WrongAlgorithm(String),
}
