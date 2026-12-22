use bip39::{Language, Mnemonic};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{build_aad, decrypt_v1, encrypt_v1, CryptoError, MasterKey, KEY_LEN};

pub const RECOVERY_WORD_COUNT: usize = 24;

/// Generates a 24-word BIP-39 recovery phrase from 256 bits of OS entropy.
pub fn generate_recovery_phrase() -> Result<String, CryptoError> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &*entropy)
        .map_err(|e| CryptoError::Recovery(e.to_string()))?;
    Ok(mnemonic.to_string())
}

fn derive_recovery_wrapping_key(phrase: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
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
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let hk = Hkdf::<Sha256>::new(Some(b"vaultnotes-recovery-v1"), &*seed);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"vaultnotes/recovery_wrap/v1", &mut *key)
        .map_err(|e| CryptoError::Recovery(format!("hkdf expand failed: {e}")))?;
    Ok(key)
}

/// Wraps the Vault Master Key under a key derived from the 24-word recovery phrase.
pub fn wrap_master_key_with_recovery(
    vault_id: &[u8],
    master_key: &MasterKey,
    phrase: &str,
) -> Result<Vec<u8>, CryptoError> {
    let wrap_key = derive_recovery_wrapping_key(phrase)?;
    let aad = build_aad(vault_id, b"master_key", "recovery_wrap");
    encrypt_v1(&wrap_key, &aad, master_key.as_bytes())
}

/// Unwraps the Vault Master Key using the 24-word recovery phrase.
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
