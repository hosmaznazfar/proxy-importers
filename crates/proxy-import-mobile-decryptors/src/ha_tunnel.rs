//! Manual-passphrase HA Tunnel Plus AES-128-ECB export decoder.
//! This intentionally ships no embedded keys and performs no lock bypass.
use aes_legacy::Aes128;
use aes_legacy::cipher::{BlockDecryptMut, KeyInit, block_padding::NoPadding};
use base64::{Engine as _, engine::general_purpose};
use ecb::Decryptor;
use serde_json::Value;
use sha1::{Digest, Sha1};
use thiserror::Error;

const MAX_FILE: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum HaTunnelError {
    #[error("HA Tunnel Plus ciphertext is not a valid AES-128-ECB block sequence")]
    InvalidCiphertext,
    #[error("HA Tunnel Plus passphrase is incorrect or the decrypted payload is not valid JSON")]
    WrongPasswordOrInvalidJson,
    #[error("HA Tunnel Plus decrypted JSON exceeds the supported resource limits")]
    ResourceLimit,
}

pub fn looks_like_hat_file(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_FILE {
        return false;
    }
    let ciphertext = decode_ciphertext(bytes);
    ciphertext.len() >= 16 && ciphertext.len().is_multiple_of(16)
}

pub fn decrypt_hat_file(bytes: &[u8], password: &str) -> Result<Value, HaTunnelError> {
    if bytes.is_empty() || bytes.len() > MAX_FILE {
        return Err(HaTunnelError::ResourceLimit);
    }
    let ciphertext = decode_ciphertext(bytes);
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(HaTunnelError::InvalidCiphertext);
    }

    let digest = Sha1::digest(password.as_bytes());
    let cipher = Decryptor::<Aes128>::new_from_slice(&digest[..16])
        .map_err(|_| HaTunnelError::WrongPasswordOrInvalidJson)?;
    let mut plaintext = cipher
        .decrypt_padded_vec_mut::<NoPadding>(&ciphertext)
        .map_err(|_| HaTunnelError::WrongPasswordOrInvalidJson)?;
    while plaintext.last() == Some(&0) {
        plaintext.pop();
    }
    serde_json::from_slice(&plaintext).map_err(|_| HaTunnelError::WrongPasswordOrInvalidJson)
}

fn decode_ciphertext(bytes: &[u8]) -> Vec<u8> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let compact = text
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect::<Vec<_>>();
        for engine in [
            &general_purpose::STANDARD,
            &general_purpose::STANDARD_NO_PAD,
            &general_purpose::URL_SAFE,
            &general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(decoded) = engine.decode(&compact) {
                return decoded;
            }
        }
    }
    bytes.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_legacy::cipher::{BlockEncryptMut, KeyInit, block_padding::NoPadding};
    use ecb::Encryptor;

    const PASSWORD: &str = "owned-fixture-passphrase";

    #[test]
    fn decrypts_generated_hat_aes_ecb_json_with_user_passphrase() {
        let json = br#"{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"edge.example","port":443,"users":[{"id":"11111111-1111-4111-8111-111111111111"}]}]}}]}"#;
        let fixture = encrypt_fixture(json, PASSWORD);
        assert!(looks_like_hat_file(&fixture));
        let decoded = decrypt_hat_file(&fixture, PASSWORD).unwrap();
        assert_eq!(decoded["outbounds"][0]["protocol"], "vless");
    }

    #[test]
    fn rejects_wrong_hat_passphrase() {
        let fixture = encrypt_fixture(br#"{"profile":"fixture"}"#, PASSWORD);
        assert!(decrypt_hat_file(&fixture, "wrong-password").is_err());
    }

    fn encrypt_fixture(json: &[u8], password: &str) -> Vec<u8> {
        let padding = (16 - json.len() % 16) % 16;
        let mut plaintext = json.to_vec();
        plaintext.extend(std::iter::repeat_n(0, padding));
        let digest = Sha1::digest(password.as_bytes());
        let cipher = Encryptor::<Aes128>::new_from_slice(&digest[..16]).unwrap();
        general_purpose::STANDARD
            .encode(cipher.encrypt_padded_vec_mut::<NoPadding>(&plaintext))
            .into_bytes()
    }
}
