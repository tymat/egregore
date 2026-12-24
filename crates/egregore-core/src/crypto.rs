//! Password hashing helpers (Argon2id).
//!
//! Parameters follow docs/ARCHITECTURE.md §10.3: m = 64 MiB, t = 3,
//! p = 1 as the floor; tunable later via config.

use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::CryptoError;

/// Memory cost in KiB (64 MiB).
pub const M_KIB: u32 = 65_536;
/// Time cost (passes).
pub const T_COST: u32 = 3;
/// Parallelism.
pub const P_COST: u32 = 1;

/// Hash a password with Argon2id, returning the PHC string.
pub fn hash_password(password: &str) -> Result<String, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::EmptyPassword);
    }
    let params = Params::new(M_KIB, T_COST, P_COST, None)
        .map_err(|err| CryptoError::Params(err.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let salt = SaltString::generate(&mut OsRng);
    let hash = argon
        .hash_password(password.as_bytes(), &salt)
        .map_err(|err| CryptoError::Hash(err.to_string()))?;
    Ok(hash.to_string())
}

/// Verify a password against an Argon2id PHC string. Returns `Ok(false)`
/// on a password mismatch; only malformed hashes are errors.
pub fn verify_password(password: &str, phc: &str) -> Result<bool, CryptoError> {
    if password.is_empty() {
        return Err(CryptoError::EmptyPassword);
    }
    let parsed = PasswordHash::new(phc).map_err(|err| CryptoError::Parse(err.to_string()))?;
    if parsed.algorithm.as_str() != "argon2id" {
        return Err(CryptoError::WrongAlgorithm(parsed.algorithm.to_string()));
    }
    if parsed.hash.is_none() {
        return Err(CryptoError::Parse("hash output missing".to_string()));
    }
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_roundtrip() {
        let phc = hash_password("correct horse battery staple").unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery staple", &phc).unwrap());
        assert!(!verify_password("wrong password", &phc).unwrap());
    }

    #[test]
    fn rejects_empty_and_malformed() {
        assert!(matches!(hash_password(""), Err(CryptoError::EmptyPassword)));
        assert!(matches!(
            verify_password("x", ""),
            Err(CryptoError::Parse(_))
        ));
    }
}
