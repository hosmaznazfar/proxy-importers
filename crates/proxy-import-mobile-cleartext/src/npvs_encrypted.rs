//! Creator-passphrase NPVS Gen-1 and Gen-2 authenticated envelope decoding.
//! AppKey and recipient-private-key unlock paths are deliberately unsupported.
use base64::{Engine as _, engine::general_purpose};
use proxy_import_api::ImportError;
use ring::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, KeyType, Salt},
    pbkdf2::{self, PBKDF2_HMAC_SHA256},
};
use serde_json::Value;
use std::num::NonZeroU32;

const MAX_FILE: usize = 1024 * 1024;
const MAX_ITERATIONS: u32 = 2_000_000;

struct KeyLength(usize);
impl KeyType for KeyLength {
    fn len(&self) -> usize {
        self.0
    }
}

fn invalid() -> ImportError {
    ImportError::InvalidInput(
        "NPVS envelope is malformed or contains unsupported parameters".into(),
    )
}
fn read_u16(bytes: &[u8], offset: usize) -> Result<u16, ImportError> {
    let value = bytes.get(offset..offset + 2).ok_or_else(invalid)?;
    Ok(u16::from_be_bytes([value[0], value[1]]))
}
fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, ImportError> {
    let value = bytes.get(offset..offset + 4).ok_or_else(invalid)?;
    Ok(u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
}
fn range(bytes: &[u8], start: usize, length: usize) -> Result<&[u8], ImportError> {
    let end = start.checked_add(length).ok_or_else(invalid)?;
    bytes.get(start..end).ok_or_else(invalid)
}
fn b64(value: &Value) -> Result<Vec<u8>, ImportError> {
    let value = value.as_str().ok_or_else(invalid)?;
    general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| general_purpose::URL_SAFE.decode(value))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(value))
        .or_else(|_| general_purpose::STANDARD.decode(value))
        .map_err(|_| invalid())
}
fn pbkdf2_key(password: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], ImportError> {
    if iterations == 0 || salt.len() != 16 {
        return Err(invalid());
    }
    if iterations > MAX_ITERATIONS {
        return Err(ImportError::ResourceLimitExceeded(
            "NPVS passphrase KDF exceeds the importer work limit".into(),
        ));
    }
    let iterations = NonZeroU32::new(iterations).ok_or_else(invalid)?;
    let mut key = [0u8; 32];
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        password.as_bytes(),
        &mut key,
    );
    Ok(key)
}
fn hkdf_key(secret: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32], ImportError> {
    let prk = Salt::new(HKDF_SHA256, salt).extract(secret);
    let info_parts = [info];
    let okm = prk
        .expand(&info_parts, KeyLength(32))
        .map_err(|_| invalid())?;
    let mut key = [0u8; 32];
    okm.fill(&mut key).map_err(|_| invalid())?;
    Ok(key)
}
fn open(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, ImportError> {
    if key.len() != 32 || nonce.len() != 12 || ciphertext.len() < 16 {
        return Err(invalid());
    }
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| invalid())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| invalid())?;
    let mut buffer = ciphertext.to_vec();
    key.open_in_place(nonce, Aad::from(aad), &mut buffer)
        .map(|plaintext| plaintext.to_vec())
        .map_err(|_| ImportError::InvalidPassword)
}
fn json(bytes: &[u8]) -> Result<Value, ImportError> {
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

pub(super) fn unsupported_key_method_reason(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 60 || &bytes[..4] != b"NPVS" || bytes[4] != 5 {
        return None;
    }
    let header_len = u32::from_be_bytes(bytes.get(5..9)?.try_into().ok()?) as usize;
    if !(51..=MAX_FILE).contains(&header_len) || bytes.len() < 9usize.checked_add(header_len)? {
        return None;
    }
    match bytes[59] {
        2 => Some(
            "NPVS Gen-2 uses AppKey method 2; Proxyctl supports only creator-passphrase method 1. AppKey unlock and application-lock bypass are not attempted.",
        ),
        _ => None,
    }
}

pub(super) fn unsupported_creator_key_reason(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 9 || &bytes[..4] != b"NPVS" {
        return None;
    }
    let header_len = u32::from_be_bytes(bytes.get(5..9)?.try_into().ok()?) as usize;
    if !(2..=MAX_FILE).contains(&header_len) || bytes.len() < 9usize.checked_add(header_len)? {
        return None;
    }
    let header = &bytes[9..9 + header_len];
    match bytes[4] {
        0 | 1 => {
            let value: Value = serde_json::from_slice(header).ok()?;
            let Some(passphrase) = value.get("passphrase") else {
                return Some("NPVS Gen-1 uses a non-passphrase key method (such as AppKey/recipient-key); that unlock method is not supported. The original file is retained.".into());
            };
            if passphrase.get("kdf").and_then(Value::as_str) != Some("pbkdf2-hmac-sha256") {
                return Some(
                    "NPVS Gen-1 uses an unsupported passphrase KDF; the original file is retained."
                        .into(),
                );
            }
            None
        }
        5 => {
            if header.len() < 51 {
                return None;
            }
            if header[0] != 1 {
                return Some("NPVS Gen-2 envelope metadata version is unsupported; the original file is retained.".into());
            }
            if header[50] != 1 {
                let method = match header[50] {
                    0 => "recipient-private-key method 0",
                    2 => "AppKey method 2",
                    _ => "unknown key method",
                };
                return Some(format!(
                    "NPVS Gen-2 uses {method}; only creator-passphrase method 1 is supported. No alternate key recovery or application-lock bypass is attempted; the original file is retained."
                ));
            }
            None
        }
        _ => Some(format!(
            "NPVS generation {} is not supported; the original file is retained.",
            bytes[4]
        )),
    }
}

pub(super) fn supports_creator_password(bytes: &[u8]) -> Result<bool, ImportError> {
    if bytes.len() > MAX_FILE {
        return Err(ImportError::ResourceLimitExceeded(
            "NPVS file exceeds 1 MiB".into(),
        ));
    }
    if bytes.len() < 9 || &bytes[..4] != b"NPVS" {
        return Err(invalid());
    }
    if !matches!(bytes[4], 0 | 1 | 5) {
        return Ok(false);
    }
    let header_len = read_u32(bytes, 5)? as usize;
    if !(2..=MAX_FILE).contains(&header_len) {
        return Err(invalid());
    }
    let header = range(bytes, 9, header_len)?;
    match bytes[4] {
        0 | 1 => {
            let value = json(header)?;
            let Some(lock) = value.get("passphrase") else {
                return Ok(false);
            };
            if lock.get("kdf").and_then(Value::as_str) != Some("pbkdf2-hmac-sha256") {
                return Ok(false);
            }
            let iterations = lock
                .get("iters")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let salt = lock.get("salt").map(b64).transpose()?;
            let wrap = lock.get("wrap").map(b64).transpose()?;
            if iterations.is_some_and(|value| value > MAX_ITERATIONS) {
                return Err(ImportError::ResourceLimitExceeded(
                    "NPVS passphrase KDF exceeds the importer work limit".into(),
                ));
            }
            Ok(
                iterations.is_some_and(|value| value > 0)
                    && salt.is_some_and(|value| value.len() == 16)
                    && wrap.is_some_and(|value| value.len() == 60),
            )
        }
        5 => {
            if header.len() < 135 || header[0] != 1 || header[50] != 1 {
                return Ok(false);
            }
            let recipients = read_u16(header, 51)? as usize;
            if recipients > 1024 {
                return Err(invalid());
            }
            let key_offset = 53usize
                .checked_add(recipients.checked_mul(125).ok_or_else(invalid)?)
                .ok_or_else(invalid)?;
            let iterations = read_u32(header, key_offset)?;
            if iterations > MAX_ITERATIONS {
                return Err(ImportError::ResourceLimitExceeded(
                    "NPVS passphrase KDF exceeds the importer work limit".into(),
                ));
            }
            let salt = range(header, key_offset + 4, 16)?;
            let wrap = range(header, key_offset + 20, 60)?;
            Ok(iterations > 0 && salt.len() == 16 && wrap.len() == 60)
        }
        _ => Ok(false),
    }
}

pub(super) fn decrypt(
    bytes: &[u8],
    password: &str,
) -> Result<(Value, u8, Option<Value>), ImportError> {
    if bytes.len() > MAX_FILE {
        return Err(ImportError::ResourceLimitExceeded(
            "NPVS file exceeds 1 MiB".into(),
        ));
    }
    if bytes.len() < 9 || &bytes[..4] != b"NPVS" {
        return Err(invalid());
    }
    match bytes[4] {
        0 | 1 => decrypt_gen1(bytes, password).map(|value| (value, 1, None)),
        5 => decrypt_gen2(bytes, password).map(|(value, metadata)| (value, 5, Some(metadata))),
        _ => Err(ImportError::UnsupportedRequiredSettings),
    }
}

fn decrypt_gen1(bytes: &[u8], password: &str) -> Result<Value, ImportError> {
    let header_len = read_u32(bytes, 5)? as usize;
    if !(2..=MAX_FILE).contains(&header_len) {
        return Err(invalid());
    }
    let header_bytes = range(bytes, 9, header_len)?;
    let header = json(header_bytes)?;
    let lock = header
        .get("passphrase")
        .ok_or(ImportError::UnsupportedRequiredSettings)?;
    if lock.get("kdf").and_then(Value::as_str) != Some("pbkdf2-hmac-sha256") {
        return Err(ImportError::UnsupportedRequiredSettings);
    }
    let iterations = lock
        .get("iters")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(invalid)?;
    let salt = b64(lock.get("salt").ok_or_else(invalid)?)?;
    let wrap = b64(lock.get("wrap").ok_or_else(invalid)?)?;
    if wrap.len() != 60 {
        return Err(invalid());
    }
    let kdk = pbkdf2_key(password, &salt, iterations)?;
    let dek = open(&kdk, &wrap[..12], &wrap[12..], &salt)?;
    if dek.len() != 32 {
        return Err(invalid());
    }

    let nonce_offset = 9usize.checked_add(header_len).ok_or_else(invalid)?;
    let nonce = range(bytes, nonce_offset, 12)?;
    let body_len = read_u32(bytes, nonce_offset + 12)? as usize;
    let sealed = range(bytes, nonce_offset + 16, body_len)?;
    let end = nonce_offset
        .checked_add(16)
        .and_then(|v| v.checked_add(body_len))
        .ok_or_else(invalid)?;
    if end.checked_add(64) != Some(bytes.len()) {
        return Err(invalid());
    }
    let plaintext = open(&dek, nonce, sealed, header_bytes)?;
    json(&plaintext)
}

fn decrypt_gen2(bytes: &[u8], password: &str) -> Result<(Value, Value), ImportError> {
    let header_len = read_u32(bytes, 5)? as usize;
    if !(135..=MAX_FILE).contains(&header_len) {
        return Err(invalid());
    }
    let header = range(bytes, 9, header_len)?;
    if header[0] != 1 {
        return Err(ImportError::UnsupportedRequiredSettings);
    }
    let method = header[50];
    if method != 1 {
        return Err(ImportError::UnsupportedRequiredSettings);
    }
    let recipient_count = read_u16(header, 51)? as usize;
    if recipient_count > 1024 {
        return Err(invalid());
    }
    let key_offset = 53usize
        .checked_add(recipient_count.checked_mul(125).ok_or_else(invalid)?)
        .ok_or_else(invalid)?;
    let iterations = read_u32(header, key_offset)?;
    let salt = range(header, key_offset + 4, 16)?;
    let wrap = range(header, key_offset + 20, 60)?;
    let meta_len_offset = key_offset.checked_add(80).ok_or_else(invalid)?;
    let meta_len = read_u32(header, meta_len_offset)? as usize;
    if meta_len < 16
        || meta_len_offset
            .checked_add(4)
            .and_then(|v| v.checked_add(meta_len))
            != Some(header_len)
    {
        return Err(invalid());
    }
    let prefix = range(header, 0, meta_len_offset)?;
    let meta = range(header, meta_len_offset + 4, meta_len)?;
    let kdk = pbkdf2_key(password, salt, iterations)?;
    let dek = open(&kdk, &wrap[..12], &wrap[12..], salt)?;
    if dek.len() != 32 {
        return Err(invalid());
    }

    let body_offset = 9usize.checked_add(header_len).ok_or_else(invalid)?;
    let nonce = range(bytes, body_offset, 12)?;
    let body_len = read_u32(bytes, body_offset + 12)? as usize;
    let body = range(bytes, body_offset + 16, body_len)?;
    if body_offset
        .checked_add(16)
        .and_then(|v| v.checked_add(body_len))
        .and_then(|v| v.checked_add(64))
        != Some(bytes.len())
    {
        return Err(invalid());
    }

    let metadata_key = hkdf_key(&dek, nonce, b"NPVS-v5/metadata")?;
    let metadata = open(&metadata_key, nonce, meta, prefix)?;
    let metadata = json(&metadata)?;

    if body.len() < 38 || &body[..4] != b"NPF\x01" {
        return Err(invalid());
    }
    let content_id = range(body, 4, 32)?;
    let row_count = read_u16(body, 36)? as usize;
    if row_count > 4096 {
        return Err(invalid());
    }
    let mut offset = 38usize;
    let mut fields = std::collections::BTreeMap::<u16, Vec<u8>>::new();
    for _ in 0..row_count {
        let sequence = read_u16(body, offset)?;
        let flags = read_u16(body, offset + 2)?;
        let sealed_len = read_u16(body, offset + 4)? as usize;
        if flags != 0 || sealed_len < 16 || fields.contains_key(&sequence) {
            return Err(invalid());
        }
        let sealed = range(body, offset + 6, sealed_len)?;
        let field_info = [b"NPV-fields-v1/field/".as_slice(), &sequence.to_be_bytes()].concat();
        let field_key = hkdf_key(&dek, content_id, &field_info)?;
        let plain_len = sealed_len.checked_sub(16).ok_or_else(invalid)? as u32;
        let aad = [
            b"NPV-fields-v1/record/".as_slice(),
            content_id,
            &sequence.to_be_bytes(),
            &plain_len.to_be_bytes(),
        ]
        .concat();
        let plaintext = open(&field_key, &[0u8; 12], sealed, &aad)?;
        fields.insert(sequence, plaintext);
        offset = offset
            .checked_add(6)
            .and_then(|v| v.checked_add(sealed_len))
            .ok_or_else(invalid)?;
    }
    let trailer_len = body.len().checked_sub(offset).ok_or_else(invalid)?;
    if trailer_len != 0 && trailer_len != 32 {
        return Err(invalid());
    }
    let sentinel = fields.get(&u16::MAX).ok_or_else(invalid)?;
    let mut config = json(sentinel)?;
    substitute(&mut config, &fields, 0, None)?;
    if !config
        .get("configs")
        .and_then(Value::as_array)
        .is_some_and(|rows| !rows.is_empty())
    {
        return Err(invalid());
    }
    Ok((config, metadata))
}

fn substitute(
    value: &mut Value,
    fields: &std::collections::BTreeMap<u16, Vec<u8>>,
    depth: usize,
    parent_key: Option<&str>,
) -> Result<(), ImportError> {
    if depth > 32 {
        return Err(ImportError::ResourceLimitExceeded(
            "NPVS field table nesting limit exceeded".into(),
        ));
    }
    match value {
        Value::Number(number) => {
            if !matches!(
                parent_key,
                Some("configType" | "configVersion" | "addedTime")
            ) && let Some(sequence) = number.as_u64().and_then(|v| u16::try_from(v).ok())
                && let Some(bytes) = fields.get(&sequence)
            {
                let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
                let unwrapped = if text.starts_with('"') && text.ends_with('"') {
                    serde_json::from_str::<String>(text).map_err(|_| invalid())?
                } else {
                    text.to_owned()
                };
                *value = Value::String(decode_marker(&unwrapped)?);
            }
        }
        Value::String(text) => *text = decode_marker(text)?,
        Value::Array(values) => {
            for value in values {
                substitute(value, fields, depth + 1, parent_key)?;
            }
        }
        Value::Object(values) => {
            for (key, value) in values.iter_mut() {
                substitute(value, fields, depth + 1, Some(key))?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn decode_marker(text: &str) -> Result<String, ImportError> {
    let Some(token) = text.strip_prefix("npvs1:") else {
        return Ok(text.to_owned());
    };
    if token.is_empty() || token.len() > 128 * 1024 || token.len() % 4 == 1 {
        return Err(invalid());
    }
    let bytes = general_purpose::STANDARD
        .decode(token)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(token))
        .or_else(|_| general_purpose::URL_SAFE.decode(token))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(token))
        .map_err(|_| invalid())?;
    String::from_utf8(bytes).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MobileCleartextImporter, napsternetv};
    use proxy_import_api::{ImportInput, ImportOptions, Importer};
    use proxy_import_model::SecretString;
    use serde_json::json;

    const PASSWORD: &str = "synthetic-only-passphrase";

    fn seal(key: &[u8], nonce: [u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, key).unwrap();
        let key = LessSafeKey::new(unbound);
        let mut output = plaintext.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut output,
        )
        .unwrap();
        output
    }

    fn gen1_fixture() -> Vec<u8> {
        let salt = [1u8; 16];
        let dek = [2u8; 32];
        let wrap_nonce = [3u8; 12];
        let kdk = pbkdf2_key(PASSWORD, &salt, 1000).unwrap();
        let mut wrap = wrap_nonce.to_vec();
        wrap.extend(seal(&kdk, wrap_nonce, &salt, &dek));
        let header = json!({"passphrase":{"kdf":"pbkdf2-hmac-sha256","iters":1000,"salt":general_purpose::URL_SAFE_NO_PAD.encode(salt),"wrap":general_purpose::URL_SAFE_NO_PAD.encode(wrap)}}).to_string().into_bytes();
        let nonce = [4u8; 12];
        let plaintext = json!({"configs":[{"name":"NPVS Gen1","v2rayProfile":{"configType":5,"server":"edge.example","serverPort":"443","password":"f47ac10b-58cc-4372-a567-0e02b2c3d4e5","network":"tcp","security":"tls"}}]}).to_string();
        let sealed = seal(&dek, nonce, &header, plaintext.as_bytes());
        let mut file = b"NPVS\x01".to_vec();
        file.extend((header.len() as u32).to_be_bytes());
        file.extend(header);
        file.extend(nonce);
        file.extend((sealed.len() as u32).to_be_bytes());
        file.extend(sealed);
        file.extend([0u8; 64]);
        file
    }

    #[test]
    fn identifies_unsupported_gen2_key_method_without_guessing_an_unlock_path() {
        let mut bytes = vec![0u8; 9 + 135];
        bytes[..4].copy_from_slice(b"NPVS");
        bytes[4] = 5;
        bytes[5..9].copy_from_slice(&135u32.to_be_bytes());
        bytes[9] = 1;
        bytes[59] = 2;
        assert!(
            unsupported_key_method_reason(&bytes)
                .unwrap()
                .contains("method 2")
        );
    }

    #[test]
    fn identifies_gen2_recipient_private_key_method_without_password_fallback() {
        let mut bytes = vec![0u8; 9 + 53];
        bytes[..4].copy_from_slice(b"NPVS");
        bytes[4] = 5;
        bytes[5..9].copy_from_slice(&53u32.to_be_bytes());
        bytes[9] = 1;
        bytes[9 + 50] = 0;
        assert!(
            unsupported_creator_key_reason(&bytes)
                .unwrap()
                .contains("recipient-private-key method 0")
        );
        assert!(!supports_creator_password(&bytes).unwrap());
    }

    fn gen2_fixture() -> Vec<u8> {
        let salt = [5u8; 16];
        let dek = [6u8; 32];
        let wrap_nonce = [7u8; 12];
        let kdk = pbkdf2_key(PASSWORD, &salt, 1000).unwrap();
        let mut wrap = wrap_nonce.to_vec();
        wrap.extend(seal(&kdk, wrap_nonce, &salt, &dek));
        let body_nonce = [8u8; 12];
        let mut prefix = vec![1u8];
        prefix.extend([9u8; 16]); // config ID
        prefix.extend([10u8; 33]); // creator public key
        prefix.push(1); // creator passphrase unlock
        prefix.extend(0u16.to_be_bytes()); // no recipient records
        prefix.extend(1000u32.to_be_bytes());
        prefix.extend(salt);
        prefix.extend(wrap);
        let meta_key = hkdf_key(&dek, &body_nonce, b"NPVS-v5/metadata").unwrap();
        let metadata = seal(&meta_key, body_nonce, &prefix, b"{\"policy\":{}} ");
        let mut header = prefix.clone();
        header.extend((metadata.len() as u32).to_be_bytes());
        header.extend(metadata);

        let content_id = [11u8; 32];
        let uuid = "f47ac10b-58cc-4372-a567-0e02b2c3d4e5";
        let sentinel = json!({"configs":[{"name":105,"v2rayProfile":{"configType":5,"server":100,"serverPort":101,"password":102,"network":103,"security":104}}]}).to_string();
        let records: Vec<(u16, Vec<u8>)> = vec![
            (100, b"edge.example".to_vec()),
            (101, b"443".to_vec()),
            (102, uuid.as_bytes().to_vec()),
            (103, b"tcp".to_vec()),
            (104, b"tls".to_vec()),
            (105, b"NPVS Gen2".to_vec()),
            (u16::MAX, sentinel.into_bytes()),
        ];
        let mut body = b"NPF\x01".to_vec();
        body.extend(content_id);
        body.extend((records.len() as u16).to_be_bytes());
        for (sequence, plaintext) in records {
            let info = [b"NPV-fields-v1/field/".as_slice(), &sequence.to_be_bytes()].concat();
            let key = hkdf_key(&dek, &content_id, &info).unwrap();
            let aad = [
                b"NPV-fields-v1/record/".as_slice(),
                &content_id,
                &sequence.to_be_bytes(),
                &(plaintext.len() as u32).to_be_bytes(),
            ]
            .concat();
            let sealed = seal(&key, [0u8; 12], &aad, &plaintext);
            body.extend(sequence.to_be_bytes());
            body.extend(0u16.to_be_bytes());
            body.extend((sealed.len() as u16).to_be_bytes());
            body.extend(sealed);
        }
        let mut file = b"NPVS\x05".to_vec();
        file.extend((header.len() as u32).to_be_bytes());
        file.extend(header);
        file.extend(body_nonce);
        file.extend((body.len() as u32).to_be_bytes());
        file.extend(body);
        file.extend([0u8; 64]);
        file
    }

    #[test]
    fn gen2_metadata_and_field_records_require_valid_aead_tags() {
        let mut metadata_tampered = gen2_fixture();
        let header_len = read_u32(&metadata_tampered, 5).unwrap() as usize;
        let metadata_offset = 53 + 80 + 4;
        assert!(header_len > metadata_offset);
        metadata_tampered[9 + metadata_offset] ^= 1;
        assert_eq!(
            decrypt(&metadata_tampered, PASSWORD).unwrap_err(),
            ImportError::InvalidPassword
        );

        let mut field_tampered = gen2_fixture();
        let body_offset = 9 + header_len + 16;
        field_tampered[body_offset + 44] ^= 1;
        assert_eq!(
            decrypt(&field_tampered, PASSWORD).unwrap_err(),
            ImportError::InvalidPassword
        );
    }

    #[test]
    fn gen2_field_table_rejects_unknown_flags_and_duplicate_sequences() {
        let mut flagged = gen2_fixture();
        let header_len = read_u32(&flagged, 5).unwrap() as usize;
        let body_offset = 9 + header_len + 16;
        flagged[body_offset + 40..body_offset + 42].copy_from_slice(&1u16.to_be_bytes());
        assert!(decrypt(&flagged, PASSWORD).is_err());

        let mut duplicate = gen2_fixture();
        let first_sealed_len =
            u16::from_be_bytes([duplicate[body_offset + 42], duplicate[body_offset + 43]])
                as usize;
        let second_record = body_offset + 38 + 6 + first_sealed_len;
        let first_sequence = duplicate[body_offset + 38..body_offset + 40].to_vec();
        duplicate[second_record..second_record + 2].copy_from_slice(&first_sequence);
        assert!(decrypt(&duplicate, PASSWORD).is_err());
    }

    #[test]
    fn gen2_accepts_only_the_documented_unverified_trailer_lengths() {
        fn with_trailer(mut file: Vec<u8>, trailer_len: usize) -> Vec<u8> {
            let header_len = read_u32(&file, 5).unwrap() as usize;
            let body_len_offset = 9 + header_len + 12;
            let body_len = read_u32(&file, body_len_offset).unwrap() as usize;
            let signature_offset = file.len() - 64;
            file.splice(signature_offset..signature_offset, vec![0xA5; trailer_len]);
            file[body_len_offset..body_len_offset + 4]
                .copy_from_slice(&((body_len + trailer_len) as u32).to_be_bytes());
            file
        }

        assert!(decrypt(&with_trailer(gen2_fixture(), 32), PASSWORD).is_ok());
        assert!(decrypt(&with_trailer(gen2_fixture(), 31), PASSWORD).is_err());
    }

    #[test]
    fn rejects_npvs_kdf_work_above_the_local_limit_before_password_derivation() {
        let mut file = gen2_fixture();
        let header_len = read_u32(&file, 5).unwrap() as usize;
        assert!(header_len >= 53);
        let iterations_offset = 9 + 53;
        file[iterations_offset..iterations_offset + 4]
            .copy_from_slice(&(MAX_ITERATIONS + 1).to_be_bytes());
        assert!(matches!(
            supports_creator_password(&file),
            Err(ImportError::ResourceLimitExceeded(_))
        ));
        assert!(matches!(
            pbkdf2_key(PASSWORD, &[1u8; 16], MAX_ITERATIONS + 1),
            Err(ImportError::ResourceLimitExceeded(_))
        ));
        assert!(pbkdf2_key(PASSWORD, &[1u8; 16], 0).is_err());
    }

    #[test]
    fn gen1_creator_passphrase_decrypts_authenticated_config_and_rejects_wrong_password() {
        let file = gen1_fixture();
        assert_eq!(
            decrypt(&file, PASSWORD).unwrap().0["configs"][0]["name"],
            "NPVS Gen1"
        );
        assert_eq!(
            decrypt(&file, "incorrect").unwrap_err(),
            ImportError::InvalidPassword
        );
    }

    #[test]
    fn gen1_version_zero_and_one_share_the_authenticated_creator_password_path() {
        let mut file = gen1_fixture();
        file[4] = 0;
        let (decoded, version, _) = decrypt(&file, PASSWORD).unwrap();
        assert_eq!(version, 1);
        assert_eq!(decoded["configs"][0]["name"], "NPVS Gen1");
    }

    #[test]
    fn rejects_truncated_and_oversized_envelopes_without_panicking() {
        for file in [gen1_fixture(), gen2_fixture()] {
            for end in 0..file.len() {
                assert!(
                    decrypt(&file[..end], PASSWORD).is_err(),
                    "truncated at {end}"
                );
            }
        }
        assert!(matches!(
            decrypt(&vec![0u8; MAX_FILE + 1], PASSWORD),
            Err(ImportError::ResourceLimitExceeded(_))
        ));
    }

    #[test]
    fn gen2_creator_passphrase_decrypts_field_table_and_imports_node() {
        let file = gen2_fixture();
        let input = ImportInput {
            name: Some("fixture.npvs"),
            bytes: &file,
        };
        let (decoded, version, metadata) = decrypt(&file, PASSWORD).unwrap();
        assert_eq!(version, 5);
        let document = napsternetv::import_decoded_with_metadata(
            &input,
            decoded,
            "napsternetv-npvs-gen2",
            metadata,
        )
        .unwrap();
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(document.nodes[0].server, "edge.example");
        assert_eq!(
            document.profile.as_ref().unwrap().sections["napsternetv"].fields["envelope_metadata"]
                ["policy"],
            json!({})
        );
        assert!(
            document
                .report
                .warnings
                .iter()
                .any(|warning| warning.message.contains("producer signature"))
        );
        assert_eq!(
            document.nodes[0].identity.as_ref().unwrap().expose(),
            "f47ac10b-58cc-4372-a567-0e02b2c3d4e5"
        );
        assert_eq!(
            decrypt(&file, "incorrect").unwrap_err(),
            ImportError::InvalidPassword
        );
    }

    #[test]
    fn recognized_creator_passphrase_envelope_requests_password_and_appkey_envelope_does_not() {
        let file = gen1_fixture();
        let input = ImportInput {
            name: Some("fixture.npvs"),
            bytes: &file,
        };
        assert_eq!(
            MobileCleartextImporter
                .import(&input, &ImportOptions::default())
                .unwrap_err(),
            ImportError::PasswordRequired
        );

        let mut app_key = gen2_fixture();
        app_key[9 + 50] = 2;
        let input = ImportInput {
            name: Some("fixture.npvs"),
            bytes: &app_key,
        };
        assert!(matches!(
            MobileCleartextImporter
                .import(&input, &ImportOptions::default())
                .unwrap_err(),
            ImportError::InvalidInput(message) if message.contains("method 2")
        ));
    }

    #[test]
    fn importer_consumes_password_option_for_npvs_gen1() {
        let file = gen1_fixture();
        let input = ImportInput {
            name: Some("fixture.npvs"),
            bytes: &file,
        };
        let options = ImportOptions {
            password: Some(SecretString::new(PASSWORD)),
            ..ImportOptions::default()
        };
        let document = MobileCleartextImporter.import(&input, &options).unwrap();
        assert_eq!(document.nodes.len(), 1);
        assert_eq!(
            document.source.as_ref().unwrap().format,
            "napsternetv-npvs-gen1"
        );
    }
}
