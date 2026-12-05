//! Windows DPAPI credential protection.
//!
//! Encryption failures are reported to the caller and abort the save: a
//! credential is never silently stored in plaintext.

use super::win32::{
    CryptProtectData, CryptUnprotectData, GetLastError, LocalFree, CRYPTPROTECT_LOCAL_MACHINE,
    DATA_BLOB,
};
use crate::util::{base64_decode, base64_encode};
use std::ptr::null_mut;

const ENTROPY_BYTES: &[u8] = b"HotspotRustEntropy_v1";

pub fn encrypt_credential(plain: &str) -> Result<String, String> {
    if plain.is_empty() {
        return Ok(String::new());
    }

    unsafe {
        let mut input_bytes = plain.as_bytes().to_vec();
        let input_blob = DATA_BLOB {
            cbData: input_bytes.len() as u32,
            pbData: input_bytes.as_mut_ptr(),
        };

        let mut entropy_bytes = ENTROPY_BYTES.to_vec();
        let entropy_blob = DATA_BLOB {
            cbData: entropy_bytes.len() as u32,
            pbData: entropy_bytes.as_mut_ptr(),
        };

        let mut output_blob = DATA_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        let flags = if super::effective_system_scope() {
            CRYPTPROTECT_LOCAL_MACHINE
        } else {
            0
        };

        if CryptProtectData(
            &input_blob,
            null_mut(),
            &entropy_blob,
            null_mut(),
            null_mut(),
            flags,
            &mut output_blob,
        ) == 0
        {
            return Err(format!(
                "DPAPI encryption failed (Windows error {})",
                GetLastError()
            ));
        }

        if output_blob.pbData.is_null() || output_blob.cbData == 0 {
            return Err("DPAPI returned an empty payload".to_string());
        }
        let encrypted = std::slice::from_raw_parts(output_blob.pbData, output_blob.cbData as usize);
        let encoded = base64_encode(encrypted);
        LocalFree(output_blob.pbData as _);
        Ok(format!("v1:{}", encoded))
    }
}

pub fn decrypt_credential(cipher_text: &str) -> Result<String, String> {
    if cipher_text.is_empty() {
        return Ok(String::new());
    }

    let encoded = if let Some(encoded) = cipher_text.strip_prefix("v1:") {
        encoded
    } else if let Some(encoded) = cipher_text.strip_prefix("ENC:") {
        // Legacy DPAPI payloads from previous versions.
        encoded
    } else {
        // Legacy plaintext value: accepted for migration, re-encrypted on save.
        return Ok(cipher_text.to_string());
    };

    let encrypted = base64_decode(encoded).ok_or("credential is not valid base64")?;
    if encrypted.is_empty() {
        return Err("credential payload is empty".to_string());
    }

    unsafe {
        let mut input_bytes = encrypted;
        let input_blob = DATA_BLOB {
            cbData: input_bytes.len() as u32,
            pbData: input_bytes.as_mut_ptr(),
        };

        let mut entropy_bytes = ENTROPY_BYTES.to_vec();
        let entropy_blob = DATA_BLOB {
            cbData: entropy_bytes.len() as u32,
            pbData: entropy_bytes.as_mut_ptr(),
        };

        let mut output_blob = DATA_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };

        let flags = if super::effective_system_scope() {
            CRYPTPROTECT_LOCAL_MACHINE
        } else {
            0
        };

        if CryptUnprotectData(
            &input_blob,
            null_mut(),
            &entropy_blob,
            null_mut(),
            null_mut(),
            flags,
            &mut output_blob,
        ) == 0
        {
            return Err(format!(
                "DPAPI decryption failed (Windows error {})",
                GetLastError()
            ));
        }

        if output_blob.pbData.is_null() {
            return Err("DPAPI returned an empty payload".to_string());
        }
        let decrypted = std::slice::from_raw_parts(output_blob.pbData, output_blob.cbData as usize);
        let value = String::from_utf8_lossy(decrypted).to_string();
        LocalFree(output_blob.pbData as _);
        Ok(value)
    }
}
