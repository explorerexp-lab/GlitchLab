use bip39::{Language, Mnemonic};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    build_aad, decrypt_v1, decrypt_v2, encrypt_v1, encrypt_v2, CryptoError, MasterKey, KEY_LEN,
};

pub const RECOVERY_WORD_COUNT: usize = 24;

/// Generates a 24-word BIP-39 recovery phrase from 256 bits of OS entropy.
pub fn generate_recovery_phrase() -> Result<String, CryptoError> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &*entropy)
        .map_err(|e| CryptoError::Recovery(e.to_string()))?;
    Ok(mnemonic.to_string())
}

/// Generates a 24-word BIP-39 recovery phrase from 256 bits of OS entropy,
/// wrapped in [`Zeroizing`] so the buffer is scrubbed on drop.
pub fn generate_recovery_phrase_zeroizing() -> Result<Zeroizing<String>, CryptoError> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &*entropy)
        .map_err(|e| CryptoError::Recovery(e.to_string()))?;
    Ok(Zeroizing::new(mnemonic.to_string()))
}

fn parse_normalized_seed(phrase: &str) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    let mut normalized = Zeroizing::new(String::with_capacity(phrase.len()));
    for (i, word) in phrase.split_whitespace().enumerate() {
        if i > 0 {
            normalized.push(' ');
        }
        for ch in word.chars().flat_map(|c| c.to_lowercase()) {
            normalized.push(ch);
        }
    }
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized)
        .map_err(|e| CryptoError::Recovery(format!("invalid recovery phrase: {e}")))?;
    if mnemonic.word_count() != RECOVERY_WORD_COUNT {
        return Err(CryptoError::Recovery(format!(
            "expected {}-word recovery phrase, got {} words",
            RECOVERY_WORD_COUNT,
            mnemonic.word_count()
        )));
    }
    Ok(Zeroizing::new(mnemonic.to_seed("")))
}

fn derive_recovery_wrapping_key(phrase: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    let seed = parse_normalized_seed(phrase)?;
    let hk = Hkdf::<Sha256>::new(Some(b"vaultnotes-recovery-v1"), &*seed);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"vaultnotes/recovery_wrap/v1", &mut *key)
        .map_err(|e| CryptoError::Recovery(format!("hkdf expand failed: {e}")))?;
    Ok(key)
}

fn derive_recovery_wrapping_key_for_epoch(
    vault_id: &[u8],
    key_epoch: u64,
    phrase: &str,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    if vault_id.is_empty() {
        return Err(CryptoError::Recovery("vault_id must not be empty".into()));
    }
    let vault_len = u32::try_from(vault_id.len())
        .map_err(|_| CryptoError::Recovery("vault_id exceeds maximum length".into()))?;
    let seed = parse_normalized_seed(phrase)?;

    let epoch_be = key_epoch.to_be_bytes();
    let vault_len_be = vault_len.to_be_bytes();

    let mut salt = Vec::with_capacity(23 + 4 + vault_id.len() + 8);
    salt.extend_from_slice(b"vaultnotes-recovery-v2\0");
    salt.extend_from_slice(&vault_len_be);
    salt.extend_from_slice(vault_id);
    salt.extend_from_slice(&epoch_be);

    let mut info = Vec::with_capacity(28 + 4 + vault_id.len() + 8);
    info.extend_from_slice(b"vaultnotes/recovery_wrap/v2\0");
    info.extend_from_slice(&vault_len_be);
    info.extend_from_slice(vault_id);
    info.extend_from_slice(&epoch_be);

    let hk = Hkdf::<Sha256>::new(Some(&salt), &*seed);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(&info, &mut *key)
        .map_err(|e| CryptoError::Recovery(format!("hkdf expand failed: {e}")))?;
    Ok(key)
}

/// Wraps the Vault Master Key under a legacy v1 key derived from the 24-word recovery phrase.
pub fn wrap_master_key_with_recovery(
    vault_id: &[u8],
    master_key: &MasterKey,
    phrase: &str,
) -> Result<Vec<u8>, CryptoError> {
    let wrap_key = derive_recovery_wrapping_key(phrase)?;
    let aad = build_aad(vault_id, b"master_key", "recovery_wrap");
    encrypt_v1(&wrap_key, &aad, master_key.as_bytes())
}

/// Unwraps the Vault Master Key using the legacy v1 24-word recovery phrase format.
pub fn recover_master_key(
    vault_id: &[u8],
    wrapped_recovery_key: &[u8],
    phrase: &str,
) -> Result<MasterKey, CryptoError> {
    let wrap_key = derive_recovery_wrapping_key(phrase)?;
    let aad = build_aad(vault_id, b"master_key", "recovery_wrap");
    let plain = Zeroizing::new(decrypt_v1(&wrap_key, &aad, wrapped_recovery_key)?);
    MasterKey::from_bytes(&plain)
}

/// Wraps the Vault Master Key under a recovery key bound to both `vault_id` and `key_epoch`
/// in HKDF-SHA256 salt/info and v2 AEAD AAD. Rejects empty `vault_id`.
pub fn wrap_master_key_with_recovery_for_epoch(
    vault_id: &[u8],
    key_epoch: u64,
    master_key: &MasterKey,
    phrase: &str,
) -> Result<Vec<u8>, CryptoError> {
    let wrap_key = derive_recovery_wrapping_key_for_epoch(vault_id, key_epoch, phrase)?;
    encrypt_v2(
        &wrap_key,
        key_epoch,
        vault_id,
        b"master_key",
        "recovery_wrap",
        master_key.as_bytes(),
    )
}

/// Unwraps the Vault Master Key from an epoch-bound recovery wrapper, verifying both
/// `vault_id` and `key_epoch` in HKDF key derivation and v2 AEAD AAD. Rejects empty `vault_id`.
pub fn recover_master_key_for_epoch(
    vault_id: &[u8],
    key_epoch: u64,
    wrapped_recovery_key: &[u8],
    phrase: &str,
) -> Result<MasterKey, CryptoError> {
    let wrap_key = derive_recovery_wrapping_key_for_epoch(vault_id, key_epoch, phrase)?;
    let plain = decrypt_v2(
        &wrap_key,
        key_epoch,
        vault_id,
        b"master_key",
        "recovery_wrap",
        wrapped_recovery_key,
    )?;
    MasterKey::from_bytes(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::{derive_kek, derive_subkeys, generate_master_key, KdfParams};
    use crate::signing::{generate_signing_keypair, sign_bytes, verify_signature};

    #[test]
    fn roundtrip_kdf_and_cipher_with_aad() {
        let params = KdfParams {
            mem_kib: 1024,
            iterations: 1,
            parallelism: 1,
            salt_b64: KdfParams::default_with_random_salt().salt_b64,
        };
        let kek = derive_kek("correct horse battery staple", &params).unwrap();
        let master = generate_master_key();
        let vault_id = b"vault-1234";
        let aad = build_aad(vault_id, b"note-1", "note_body");

        let wrapped = encrypt_v1(&kek, &aad, master.as_bytes()).unwrap();
        let unwrapped = decrypt_v1(&kek, &aad, &wrapped).unwrap();
        assert_eq!(unwrapped, master.as_bytes());

        // Wrong AAD must fail decryption.
        let wrong_aad = build_aad(vault_id, b"note-2", "note_body");
        assert!(decrypt_v1(&kek, &wrong_aad, &wrapped).is_err());

        let subkeys = derive_subkeys(&master).unwrap();
        assert_ne!(subkeys.enc_key, subkeys.blob_key);
    }

    #[test]
    fn roundtrip_recovery_phrase_and_normalization() {
        let vault_id = b"vault-recovery-test";
        let master = generate_master_key();
        let phrase = generate_recovery_phrase().unwrap();
        assert_eq!(phrase.split_whitespace().count(), 24);

        let wrapped = wrap_master_key_with_recovery(vault_id, &master, &phrase).unwrap();
        let recovered = recover_master_key(vault_id, &wrapped, &phrase).unwrap();
        assert_eq!(recovered.as_bytes(), master.as_bytes());

        // Mixed case and irregular whitespace/newlines normalize to the same recovery key.
        let messy_phrase = format!(
            "  {}\n",
            phrase
                .split_whitespace()
                .enumerate()
                .map(|(i, w)| if i % 2 == 0 {
                    w.to_uppercase()
                } else {
                    w.to_string()
                })
                .collect::<Vec<_>>()
                .join("   \t ")
        );
        let recovered_messy = recover_master_key(vault_id, &wrapped, &messy_phrase).unwrap();
        assert_eq!(recovered_messy.as_bytes(), master.as_bytes());
    }

    #[test]
    fn epoch_bound_recovery_roundtrip_and_rejection_cases() {
        let vault_id = b"vault-recovery-epoch-test";
        let master = generate_master_key();
        let phrase = generate_recovery_phrase_zeroizing().unwrap();
        assert_eq!(phrase.split_whitespace().count(), RECOVERY_WORD_COUNT);

        // Empty vault_id must be rejected on both wrap and recover.
        assert!(matches!(
            wrap_master_key_with_recovery_for_epoch(b"", 1, &master, &phrase),
            Err(CryptoError::Recovery(_))
        ));
        assert!(matches!(
            recover_master_key_for_epoch(b"", 1, b"ignored", &phrase),
            Err(CryptoError::Recovery(_))
        ));

        let wrapped_e2 =
            wrap_master_key_with_recovery_for_epoch(vault_id, 2, &master, &phrase).unwrap();
        let recovered_e2 =
            recover_master_key_for_epoch(vault_id, 2, &wrapped_e2, &phrase).unwrap();
        assert_eq!(recovered_e2.as_bytes(), master.as_bytes());

        // Stale/wrong key_epoch must fail header check; tampered header epoch must fail AEAD/HKDF check.
        assert!(matches!(
            recover_master_key_for_epoch(vault_id, 1, &wrapped_e2, &phrase),
            Err(CryptoError::InvalidFrame(_))
        ));
        assert!(matches!(
            recover_master_key_for_epoch(vault_id, 3, &wrapped_e2, &phrase),
            Err(CryptoError::InvalidFrame(_))
        ));
        let mut tampered_epoch = wrapped_e2.clone();
        tampered_epoch[1..9].copy_from_slice(&1u64.to_be_bytes());
        assert!(matches!(
            recover_master_key_for_epoch(vault_id, 1, &tampered_epoch, &phrase),
            Err(CryptoError::Decrypt)
        ));

        // Wrong vault_id must fail decryption.
        assert!(matches!(
            recover_master_key_for_epoch(b"other-vault", 2, &wrapped_e2, &phrase),
            Err(CryptoError::Decrypt)
        ));

        // Epoch-bound v2 ciphertext cannot be unwrapped via legacy v1 recover_master_key.
        assert!(matches!(
            recover_master_key(vault_id, &wrapped_e2, &phrase),
            Err(CryptoError::InvalidFrame(_))
        ));
    }

    #[test]
    fn rejects_invalid_wrong_or_short_recovery_phrases_and_wrong_aad() {
        let vault_id = b"vault-recovery-test";
        let master = generate_master_key();
        let phrase = generate_recovery_phrase().unwrap();
        let other_phrase = generate_recovery_phrase().unwrap();
        let wrapped = wrap_master_key_with_recovery(vault_id, &master, &phrase).unwrap();

        // Empty phrase
        assert!(matches!(
            recover_master_key(vault_id, &wrapped, ""),
            Err(CryptoError::Recovery(_))
        ));

        // Gibberish / non-BIP39 words
        assert!(matches!(
            recover_master_key(vault_id, &wrapped, "not a valid bip39 recovery phrase at all"),
            Err(CryptoError::Recovery(_))
        ));

        // Valid 12-word BIP-39 phrase must be rejected (24 words required)
        let twelve_words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert!(matches!(
            wrap_master_key_with_recovery(vault_id, &master, twelve_words),
            Err(CryptoError::Recovery(_))
        ));
        assert!(matches!(
            recover_master_key(vault_id, &wrapped, twelve_words),
            Err(CryptoError::Recovery(_))
        ));

        // Invalid checksum (replace last word with another valid BIP-39 word)
        let mut words: Vec<&str> = phrase.split_whitespace().collect();
        words[23] = if words[23] == "abandon" { "ability" } else { "abandon" };
        let bad_checksum = words.join(" ");
        assert!(matches!(
            recover_master_key(vault_id, &wrapped, &bad_checksum),
            Err(CryptoError::Recovery(_))
        ));

        // Wrong valid 24-word phrase fails AEAD decryption
        assert!(matches!(
            recover_master_key(vault_id, &wrapped, &other_phrase),
            Err(CryptoError::Decrypt)
        ));

        // Wrong vault_id (wrong AAD) fails AEAD decryption
        assert!(matches!(
            recover_master_key(b"other-vault", &wrapped, &phrase),
            Err(CryptoError::Decrypt)
        ));

        // Tampered ciphertext fails AEAD decryption
        let mut tampered = wrapped.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            recover_master_key(vault_id, &tampered, &phrase),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn ed25519_sign_and_verify() {
        let kp = generate_signing_keypair();
        let msg = b"canonical-op-bytes";
        let sig = sign_bytes(&kp, msg);
        assert!(verify_signature(&kp.pubkey_bytes(), msg, &sig).is_ok());
        assert!(verify_signature(&kp.pubkey_bytes(), b"tampered", &sig).is_err());
    }
}
