//! Credential encryption for Linux, plus legacy `ENC:` migration.
//!
//! New credentials are sealed with ChaCha20-Poly1305 using a random per-install
//! key file (`secret.key`, mode 0600) via the shared Unix module. The old
//! machine-id XOR format is still readable so existing installs keep working.

use super::super::unix;
use crate::util::base64_decode;
use std::fs;
use std::path::PathBuf;

const KEY_FILE: &str = "secret.key";

fn key_path() -> PathBuf {
    super::get_config_path().with_file_name(KEY_FILE)
}

/// The pre-2.0 obfuscation key derived from the machine id. Kept only to read
/// and migrate existing files; new data never uses it.
fn legacy_machine_key() -> Result<Vec<u8>, String> {
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(machine_id) = fs::read_to_string(path) {
            let machine_id = machine_id.trim();
            if !machine_id.is_empty() {
                let mut key = machine_id.as_bytes().to_vec();
                key.extend_from_slice(b"_HotspotLinuxEntropy_v1");
                return Ok(key);
            }
        }
    }
    Err("cannot read a machine id to decrypt legacy credentials".to_string())
}

fn legacy_xor(data: &[u8], key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut state = 0x5A5Au32;
    for (index, &byte) in data.iter().enumerate() {
        let k = key[index % key.len()];
        state = state.wrapping_mul(1103515245).wrapping_add(12345);
        let mask = ((state >> 16) as u8) ^ k;
        out.push(byte ^ mask);
    }
    out
}

pub fn encrypt_credential(plain: &str) -> Result<String, String> {
    unix::encrypt_with_key_file(plain, &key_path())
}

pub fn decrypt_credential(cipher_text: &str) -> Result<String, String> {
    if cipher_text.is_empty() {
        return Ok(String::new());
    }

    if cipher_text.starts_with("v1:") {
        return unix::decrypt_v1_with_key_file(cipher_text, &key_path());
    }

    if let Some(encoded) = cipher_text.strip_prefix("ENC:") {
        let data = base64_decode(encoded).ok_or("legacy credential is not valid base64")?;
        let key = legacy_machine_key()?;
        let plain = legacy_xor(&data, &key);
        return String::from_utf8(plain)
            .map_err(|_| "legacy credential is not valid UTF-8".to_string());
    }

    // Legacy plaintext value: accepted for migration, re-encrypted on save.
    Ok(cipher_text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::base64_encode;

    #[test]
    fn legacy_cipher_round_trips() {
        let key = b"test-machine-key";
        let plain = b"p@ssw0rd with spaces";
        let encrypted = legacy_xor(plain, key);
        assert_eq!(legacy_xor(&encrypted, key), plain);
        assert_ne!(encrypted, plain);
    }

    #[test]
    fn new_cipher_round_trips_and_detects_tampering() {
        let key = [7u8; 32];
        let sealed = unix::seal_with_key("p@ssw0rd", &key).unwrap();
        assert!(sealed.starts_with("v1:"));
        assert_eq!(unix::open_with_key(&sealed, &key).unwrap(), "p@ssw0rd");

        let mut payload = base64_decode(sealed.strip_prefix("v1:").unwrap()).unwrap();
        let last = payload.len() - 1;
        payload[last] ^= 1;
        let tampered = format!("v1:{}", base64_encode(&payload));
        assert!(unix::open_with_key(&tampered, &key).is_err());
        assert!(unix::open_with_key(&sealed, &[8u8; 32]).is_err());
    }
}
