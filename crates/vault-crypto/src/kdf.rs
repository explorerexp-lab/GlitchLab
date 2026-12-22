use std::ops::Deref;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CryptoError;

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const MAX_SALT_LEN: usize = 64;

pub const MIN_MEM_KIB: u32 = 1024;
pub const MAX_MEM_KIB: u32 = 2 * 1024 * 1024;
pub const MIN_ITERATIONS: u32 = 1;
pub const MAX_ITERATIONS: u32 = 100;
pub const MIN_PARALLELISM: u32 = 1;
pub const MAX_PARALLELISM: u32 = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_b64: String,
}

impl KdfParams {
    /// Generates default Argon2id parameters (64 MiB, 3 iterations, 1 lane) with a random salt.
    pub fn default_with_random_salt() -> Self {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        Self {
            mem_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
            salt_b64: BASE64.encode(salt),
        }
    }

    pub fn decode_salt(&self) -> Result<Vec<u8>, CryptoError> {
        let salt = BASE64
            .decode(&self.salt_b64)
            .map_err(|e| CryptoError::Kdf(format!("invalid salt base64: {e}")))?;
        if salt.len() < SALT_LEN || salt.len() > MAX_SALT_LEN {
            return Err(CryptoError::Kdf(format!(
                "invalid salt length: expected {}..={} bytes, got {}",
                SALT_LEN,
                MAX_SALT_LEN,
                salt.len()
            )));
        }
        Ok(salt)
    }

    pub fn validate(&self) -> Result<(), CryptoError> {
        if !(MIN_MEM_KIB..=MAX_MEM_KIB).contains(&self.mem_kib) {
            return Err(CryptoError::Kdf(format!(
                "mem_kib {} out of allowed range {}..={}",
                self.mem_kib, MIN_MEM_KIB, MAX_MEM_KIB
            )));
        }
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.iterations) {
            return Err(CryptoError::Kdf(format!(
                "iterations {} out of allowed range {}..={}",
                self.iterations, MIN_ITERATIONS, MAX_ITERATIONS
            )));
        }
        if !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&self.parallelism) {
            return Err(CryptoError::Kdf(format!(
                "parallelism {} out of allowed range {}..={}",
                self.parallelism, MIN_PARALLELISM, MAX_PARALLELISM
            )));
        }
        let min_mem_for_lanes = self.parallelism.saturating_mul(8);
        if self.mem_kib < min_mem_for_lanes {
            return Err(CryptoError::Kdf(format!(
                "mem_kib {} must be at least 8 * parallelism ({})",
                self.mem_kib, min_mem_for_lanes
            )));
        }
        let _ = self.decode_salt()?;
        Params::new(self.mem_kib, self.iterations, self.parallelism, Some(KEY_LEN))
            .map_err(|e| CryptoError::Kdf(format!("invalid argon2 params: {e}")))?;
        Ok(())
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey(pub [u8; KEY_LEN]);

impl MasterKey {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidKeyLength);
        }
        let mut key = Self([0u8; KEY_LEN]);
        key.0.copy_from_slice(bytes);
        Ok(key)
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Kek(pub [u8; KEY_LEN]);

impl Kek {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidKeyLength);
        }
        let mut key = Self([0u8; KEY_LEN]);
        key.0.copy_from_slice(bytes);
        Ok(key)
    }
}

impl Deref for Kek {
    type Target = [u8; KEY_LEN];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for Kek {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedSubkeys {
    pub enc_key: [u8; KEY_LEN],
    pub blob_key: [u8; KEY_LEN],
    pub signing_seed: [u8; KEY_LEN],
}

pub fn generate_master_key() -> MasterKey {
    let mut key = MasterKey([0u8; KEY_LEN]);
    OsRng.fill_bytes(&mut key.0);
    key
}

pub fn derive_kek(passphrase: &str, params: &KdfParams) -> Result<Kek, CryptoError> {
    params.validate()?;
    let salt = params.decode_salt()?;
    let argon_params = Params::new(params.mem_kib, params.iterations, params.parallelism, Some(KEY_LEN))
        .map_err(|e| CryptoError::Kdf(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Kek([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut out.0)
        .map_err(|e| CryptoError::Kdf(format!("argon2id failed: {e}")))?;
    Ok(out)
}

/// Derives domain-separated subkeys from the 256-bit vault master key using HKDF-SHA256.
pub fn derive_subkeys(master_key: &MasterKey) -> Result<DerivedSubkeys, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(b"vaultnotes-kdf-v1"), master_key.as_bytes());
    let mut subkeys = DerivedSubkeys {
        enc_key: [0u8; KEY_LEN],
        blob_key: [0u8; KEY_LEN],
        signing_seed: [0u8; KEY_LEN],
    };

    hk.expand(b"vaultnotes/enc_key/v1", &mut subkeys.enc_key)
        .map_err(|e| CryptoError::Kdf(format!("hkdf expand enc_key: {e}")))?;
    hk.expand(b"vaultnotes/blob_key/v1", &mut subkeys.blob_key)
        .map_err(|e| CryptoError::Kdf(format!("hkdf expand blob_key: {e}")))?;
    hk.expand(b"vaultnotes/device_signing_key/v1", &mut subkeys.signing_seed)
        .map_err(|e| CryptoError::Kdf(format!("hkdf expand signing_seed: {e}")))?;

    Ok(subkeys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_aad, decrypt_v1, encrypt_v1};

    fn fast_params() -> KdfParams {
        KdfParams {
            mem_kib: MIN_MEM_KIB,
            iterations: 1,
            parallelism: 1,
            salt_b64: KdfParams::default_with_random_salt().salt_b64,
        }
    }

    #[test]
    fn default_params_are_valid() {
        let params = KdfParams::default_with_random_salt();
        assert!(params.validate().is_ok());
        assert_eq!(params.decode_salt().unwrap().len(), SALT_LEN);
    }

    #[test]
    fn rejects_invalid_argon2_params_and_salts() {
        let base = fast_params();

        let mut weak_mem = base.clone();
        weak_mem.mem_kib = 512;
        assert!(derive_kek("pw", &weak_mem).is_err());

        let mut zero_mem = base.clone();
        zero_mem.mem_kib = 0;
        assert!(derive_kek("pw", &zero_mem).is_err());

        let mut huge_mem = base.clone();
        huge_mem.mem_kib = MAX_MEM_KIB + 1;
        assert!(derive_kek("pw", &huge_mem).is_err());

        let mut zero_iter = base.clone();
        zero_iter.iterations = 0;
        assert!(derive_kek("pw", &zero_iter).is_err());

        let mut huge_iter = base.clone();
        huge_iter.iterations = MAX_ITERATIONS + 1;
        assert!(derive_kek("pw", &huge_iter).is_err());

        let mut zero_lanes = base.clone();
        zero_lanes.parallelism = 0;
        assert!(derive_kek("pw", &zero_lanes).is_err());

        let mut huge_lanes = base.clone();
        huge_lanes.parallelism = MAX_PARALLELISM + 1;
        assert!(derive_kek("pw", &huge_lanes).is_err());

        let mut mismatch_lanes = base.clone();
        mismatch_lanes.mem_kib = 1024;
        mismatch_lanes.parallelism = 129;
        assert!(derive_kek("pw", &mismatch_lanes).is_err());

        // Short salt (< 16 bytes)
        let mut short_salt = base.clone();
        short_salt.salt_b64 = BASE64.encode([1u8; 8]);
        assert!(derive_kek("pw", &short_salt).is_err());

        // Empty salt
        let mut empty_salt = base.clone();
        empty_salt.salt_b64 = BASE64.encode([]);
        assert!(derive_kek("pw", &empty_salt).is_err());

        // Oversized salt
        let mut long_salt = base.clone();
        long_salt.salt_b64 = BASE64.encode([1u8; MAX_SALT_LEN + 1]);
        assert!(derive_kek("pw", &long_salt).is_err());

        // Invalid base64
        let mut bad_b64 = base;
        bad_b64.salt_b64 = "not-valid-base64!!!".into();
        assert!(derive_kek("pw", &bad_b64).is_err());
    }

    #[test]
    fn wrong_passphrase_cannot_unwrap_master_key() {
        let params = fast_params();
        let kek_right = derive_kek("correct-passphrase", &params).unwrap();
        let kek_wrong = derive_kek("wrong-passphrase", &params).unwrap();
        assert_ne!(kek_right.as_bytes(), kek_wrong.as_bytes());

        let master = generate_master_key();
        let aad = build_aad(b"vault-1", b"master_key", "kek_wrap");
        let wrapped = encrypt_v1(&kek_right, &aad, master.as_bytes()).unwrap();
        assert!(decrypt_v1(&kek_wrong, &aad, &wrapped).is_err());
    }

    #[test]
    fn subkeys_are_domain_separated_and_deterministic() {
        let m1 = generate_master_key();
        let m2 = generate_master_key();

        let s1a = derive_subkeys(&m1).unwrap();
        let s1b = derive_subkeys(&m1).unwrap();
        let s2 = derive_subkeys(&m2).unwrap();

        assert_eq!(s1a.enc_key, s1b.enc_key);
        assert_eq!(s1a.blob_key, s1b.blob_key);
        assert_eq!(s1a.signing_seed, s1b.signing_seed);

        assert_ne!(s1a.enc_key, s1a.blob_key);
        assert_ne!(s1a.enc_key, s1a.signing_seed);
        assert_ne!(s1a.blob_key, s1a.signing_seed);
        assert_ne!(s1a.enc_key, s2.enc_key);
    }

    #[test]
    fn zeroize_wipes_key_material() {
        let mut master = MasterKey([0xAA; KEY_LEN]);
        master.zeroize();
        assert_eq!(master.0, [0u8; KEY_LEN]);

        let mut kek = Kek([0xBB; KEY_LEN]);
        kek.zeroize();
        assert_eq!(kek.0, [0u8; KEY_LEN]);

        let mut subkeys = DerivedSubkeys {
            enc_key: [0x11; KEY_LEN],
            blob_key: [0x22; KEY_LEN],
            signing_seed: [0x33; KEY_LEN],
        };
        subkeys.zeroize();
        assert_eq!(subkeys.enc_key, [0u8; KEY_LEN]);
        assert_eq!(subkeys.blob_key, [0u8; KEY_LEN]);
        assert_eq!(subkeys.signing_seed, [0u8; KEY_LEN]);
    }
}
