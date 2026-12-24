//! OpenSSH-style key fingerprints (`SHA256:<base64>`).

use russh::keys::HashAlg;

/// SHA256 fingerprint of a public key, OpenSSH display form
/// (`SHA256:<unpadded base64>` — the `Display` includes the prefix).
pub fn sha256(public: &russh::keys::PublicKey) -> String {
    format!("{}", public.fingerprint(HashAlg::Sha256))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_format() {
        let key = crate::hostkey::generate();
        let fp = sha256(key.public_key());
        assert!(fp.starts_with("SHA256:"), "got: {fp}");
        // "SHA256:" plus unpadded base64 of a 32-byte digest.
        let body = fp.strip_prefix("SHA256:").unwrap_or_default();
        assert_eq!(body.chars().count(), 43, "got: {fp}");
    }

    #[test]
    fn fingerprints_differ_per_key() {
        let a = crate::hostkey::generate();
        let b = crate::hostkey::generate();
        assert_ne!(sha256(a.public_key()), sha256(b.public_key()));
    }
}
