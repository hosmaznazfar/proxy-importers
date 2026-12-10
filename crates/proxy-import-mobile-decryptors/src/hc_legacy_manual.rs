//! Manual-key decoder for the older HTTP Custom CJK-XOR/AES-ECB export generation.
//! No embedded/default key list is shipped; the caller must supply a key the user owns.
use aes_legacy::Aes128;
use aes_legacy::cipher::{BlockDecryptMut, KeyInit, block_padding::NoPadding};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ecb::Decryptor;
use serde_json::{Map, Value};
use sha1::{Digest, Sha1};
use thiserror::Error;

const XOR_CHARS: [u32; 20] = [
    '。' as u32,
    '〃' as u32,
    '〄' as u32,
    '々' as u32,
    '〆' as u32,
    '〇' as u32,
    '〈' as u32,
    '〉' as u32,
    '《' as u32,
    '》' as u32,
    '「' as u32,
    '」' as u32,
    '『' as u32,
    '』' as u32,
    '【' as u32,
    '】' as u32,
    '〒' as u32,
    '〓' as u32,
    '〔' as u32,
    '〕' as u32,
];

const FIELD_NAMES: [&str; 23] = [
    "payload",
    "payloadProxyURL",
    "shouldNotWorkWithRoot",
    "lockPayloadAndServers",
    "expiryDate",
    "hasNotes",
    "noteField2",
    "sshAddress",
    "onlyAllowOnMobileData",
    "unlockRemoteProxy",
    "unknown",
    "vpnAddress",
    "sslSni",
    "shouldConnectUsingSSH",
    "udpgwPort",
    "lockPayload",
    "hasHWID",
    "hwid",
    "noteField1",
    "unlockUserAndPassword",
    "sslAndPayloadMode",
    "enablePassword",
    "password",
];

#[derive(Debug, Error)]
pub enum LegacyHcError {
    #[error("HTTP Custom legacy encrypted payload is not AES block aligned")]
    InvalidBlockLength,
    #[error("HTTP Custom legacy manual key did not decrypt a recognized [splitConfig] profile")]
    WrongKeyOrUnsupportedFormat,
    #[error("HTTP Custom legacy payload contains too many fields")]
    TooManyFields,
}

pub fn looks_like_legacy_manual_file(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 4 * 1024 * 1024 {
        return false;
    }
    std::str::from_utf8(bytes).ok().is_some_and(|text| {
        !text.contains("://")
            && text
                .chars()
                .filter(|ch| (0x3000..=0x30ff).contains(&(*ch as u32)))
                .take(9)
                .count()
                >= 8
    })
}

pub fn decrypt_legacy_manual(bytes: &[u8], password: &str) -> Result<Value, LegacyHcError> {
    let encrypted = deobfuscate_or_raw(bytes);
    if encrypted.is_empty() || !encrypted.len().is_multiple_of(16) {
        return Err(LegacyHcError::InvalidBlockLength);
    }

    let digest = Sha1::digest(password.as_bytes());
    let cipher = Decryptor::<Aes128>::new_from_slice(&digest[..16])
        .map_err(|_| LegacyHcError::WrongKeyOrUnsupportedFormat)?;
    let mut plaintext = cipher
        .decrypt_padded_vec_mut::<NoPadding>(&encrypted)
        .map_err(|_| LegacyHcError::WrongKeyOrUnsupportedFormat)?;
    while plaintext.last() == Some(&0) {
        plaintext.pop();
    }
    let text =
        std::str::from_utf8(&plaintext).map_err(|_| LegacyHcError::WrongKeyOrUnsupportedFormat)?;
    if !text.contains("[splitConfig]") {
        return Err(LegacyHcError::WrongKeyOrUnsupportedFormat);
    }

    let fields = text.split("[splitConfig]").collect::<Vec<_>>();
    if fields.len() > 2_000 {
        return Err(LegacyHcError::TooManyFields);
    }
    let mut output = Map::new();
    output.insert("format".into(), Value::String("HTTP Custom legacy".into()));
    output.insert("fieldCount".into(), Value::from(fields.len()));
    for (index, field) in fields.iter().enumerate() {
        let name = FIELD_NAMES
            .get(index)
            .map(|name| (*name).to_owned())
            .unwrap_or_else(|| format!("extraField{}", index - FIELD_NAMES.len() + 1));
        output.insert(name, Value::String((*field).to_owned()));
    }
    Ok(Value::Object(output))
}

fn deobfuscate_or_raw(bytes: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    if text.is_empty() {
        return bytes.to_vec();
    }
    let low_bytes = text
        .chars()
        .enumerate()
        .map(|(index, ch)| ((ch as u32) ^ XOR_CHARS[index % XOR_CHARS.len()]) as u8)
        .collect::<Vec<_>>();
    let compact = low_bytes
        .into_iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect::<Vec<_>>();
    STANDARD.decode(compact).unwrap_or_else(|_| bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_legacy::cipher::{BlockEncryptMut, KeyInit, block_padding::NoPadding};
    use ecb::Encryptor;
    use sha1::{Digest, Sha1};

    const FIXTURE_KEY: &str = "authorized_fixture_key";

    #[test]
    fn decrypts_generated_cjk_obfuscated_legacy_profile_with_manual_key() {
        let values = FIELD_NAMES
            .iter()
            .map(|name| match *name {
                "payload" => "CONNECT [host_port] HTTP/1.1[crlf][crlf]",
                "sshAddress" => "server.example:22@alice:secret",
                "sslSni" => "cdn.example.com",
                _ => "fixture-value",
            })
            .collect::<Vec<_>>();
        let plaintext = values.join("[splitConfig]");
        let encrypted = encrypt_ecb(plaintext.as_bytes(), FIXTURE_KEY);
        let fixture = obfuscate(&encrypted);

        let decoded = decrypt_legacy_manual(&fixture, FIXTURE_KEY).unwrap();
        assert_eq!(decoded["sshAddress"], "server.example:22@alice:secret");
        assert_eq!(decoded["sslSni"], "cdn.example.com");
        assert!(!decoded.to_string().contains(FIXTURE_KEY));
        assert!(looks_like_legacy_manual_file(&fixture));
    }

    #[test]
    fn wrong_manual_key_is_rejected_without_fabricated_output() {
        let encrypted = vec![0x42; 32];
        assert!(matches!(
            decrypt_legacy_manual(&encrypted, "wrong"),
            Err(LegacyHcError::WrongKeyOrUnsupportedFormat)
                | Err(LegacyHcError::InvalidBlockLength)
        ));
    }

    fn encrypt_ecb(data: &[u8], password: &str) -> Vec<u8> {
        let padding = (16 - data.len() % 16) % 16;
        let mut padded = data.to_vec();
        padded.extend(std::iter::repeat_n(0, padding));
        let digest = Sha1::digest(password.as_bytes());
        let cipher = Encryptor::<Aes128>::new_from_slice(&digest[..16]).unwrap();
        cipher.encrypt_padded_vec_mut::<NoPadding>(&padded)
    }

    fn obfuscate(encrypted: &[u8]) -> Vec<u8> {
        let base64 = STANDARD.encode(encrypted);
        base64
            .chars()
            .enumerate()
            .map(|(index, ch)| {
                char::from_u32((ch as u32) ^ XOR_CHARS[index % XOR_CHARS.len()]).unwrap()
            })
            .collect::<String>()
            .into_bytes()
    }
}
