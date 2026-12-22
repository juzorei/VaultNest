use anyhow::{anyhow, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const KEY_LEN: usize = 32;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64_decode(value: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(value)
        .with_context(|| "invalid base64 value")
}

pub fn token_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Derive a 32-byte key from a password and a 16-byte salt using Argon2id.
pub fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    if salt.len() < 8 {
        return Err(anyhow!("salt must be at least 8 bytes"));
    }
    let params = Params::new(19 * 1024, 2, 1, Some(KEY_LEN))
        .map_err(|err| anyhow!("invalid argon2 params: {err}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|err| anyhow!("argon2 key derivation failed: {err}"))?;
    Ok(key)
}

pub fn encrypt_json(key: &[u8; KEY_LEN], value: &Value) -> Result<(String, String)> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let nonce = XNonce::from_slice(&nonce_bytes);
    let plaintext = serde_json::to_vec(value).context("failed to serialize vault")?;
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_slice())
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok((b64_encode(&nonce_bytes), b64_encode(&ciphertext)))
}

pub fn decrypt_json(key: &[u8; KEY_LEN], nonce_b64: &str, ciphertext_b64: &str) -> Result<Value> {
    let nonce_bytes = b64_decode(nonce_b64).context("invalid nonce")?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(anyhow!("invalid nonce length"));
    }
    let ciphertext = b64_decode(ciphertext_b64).context("invalid ciphertext")?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(&nonce_bytes);
    let plaintext = cipher.decrypt(nonce, ciphertext.as_slice()).map_err(|_| {
        anyhow!("failed to decrypt vault (wrong master password or corrupted data)")
    })?;
    serde_json::from_slice(&plaintext).context("vault payload is not valid JSON")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn roundtrip_encrypt_decrypt() {
        let salt = random_bytes::<SALT_LEN>();
        let key = derive_key("correct horse battery staple", &salt).unwrap();
        let payload = json!({"entries": {"github": "secret-value"}});
        let (nonce, ciphertext) = encrypt_json(&key, &payload).unwrap();
        assert!(!ciphertext.contains("secret-value"));
        let decrypted = decrypt_json(&key, &nonce, &ciphertext).unwrap();
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn wrong_password_fails() {
        let salt = random_bytes::<SALT_LEN>();
        let key = derive_key("pass-one", &salt).unwrap();
        let wrong = derive_key("pass-two", &salt).unwrap();
        let (nonce, ciphertext) = encrypt_json(&key, &json!({"a": 1})).unwrap();
        assert!(decrypt_json(&wrong, &nonce, &ciphertext).is_err());
    }

    #[test]
    fn key_derivation_is_deterministic() {
        let salt = [7u8; SALT_LEN];
        assert_eq!(
            derive_key("pw", &salt).unwrap(),
            derive_key("pw", &salt).unwrap()
        );
        assert_ne!(
            derive_key("pw", &salt).unwrap(),
            derive_key("pw2", &salt).unwrap()
        );
    }
}
