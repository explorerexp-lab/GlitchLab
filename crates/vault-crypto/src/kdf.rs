use std::ops::Deref;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{decrypt_v2, encrypt_v2, CryptoError};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const MAX_SALT_LEN: usize = 64;

/// Production Argon2id minimum memory budget (16 MiB).
pub const PROD_MIN_MEM_KIB: u32 = 16 * 1024;
/// Production Argon2id maximum memory budget (512 MiB) to bound DoS memory allocation.
pub const PROD_MAX_MEM_KIB: u32 = 512 * 1024;
/// Production Argon2id maximum iteration count.
pub const PROD_MAX_ITERATIONS: u32 = 32;
/// Production Argon2id maximum parallelism lanes.
pub const PROD_MAX_PARALLELISM: u32 = 16;

#[cfg(not(test))]
pub const MIN_MEM_KIB: u32 = PROD_MIN_MEM_KIB;
#[cfg(test)]
pub const MIN_MEM_KIB: u32 = 1024;

#[cfg(not(test))]
pub const MAX_MEM_KIB: u32 = PROD_MAX_MEM_KIB;
#[cfg(test)]
pub const MAX_MEM_KIB: u32 = 2 * 1024 * 1024;

pub const MIN_ITERATIONS: u32 = 1;

#[cfg(not(test))]
pub const MAX_ITERATIONS: u32 = PROD_MAX_ITERATIONS;
#[cfg(test)]
pub const MAX_ITERATIONS: u32 = 100;

pub const MIN_PARALLELISM: u32 = 1;

#[cfg(not(test))]
pub const MAX_PARALLELISM: u32 = PROD_MAX_PARALLELISM;
#[cfg(test)]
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
        self.validate_with_bounds(
            MIN_MEM_KIB,
            MAX_MEM_KIB,
            MIN_ITERATIONS,
            MAX_ITERATIONS,
            MIN_PARALLELISM,
            MAX_PARALLELISM,
        )
    }

    /// Validates parameters against the tightened production Argon2id bounds.
    pub fn validate_production(&self) -> Result<(), CryptoError> {
        self.validate_with_bounds(
            PROD_MIN_MEM_KIB,
            PROD_MAX_MEM_KIB,
            MIN_ITERATIONS,
            PROD_MAX_ITERATIONS,
            MIN_PARALLELISM,
            PROD_MAX_PARALLELISM,
        )
    }

    fn validate_with_bounds(
        &self,
        min_mem_kib: u32,
        max_mem_kib: u32,
        min_iterations: u32,
        max_iterations: u32,
        min_parallelism: u32,
        max_parallelism: u32,
    ) -> Result<(), CryptoError> {
        if !(min_mem_kib..=max_mem_kib).contains(&self.mem_kib) {
            return Err(CryptoError::Kdf(format!(
                "mem_kib {} out of allowed range {}..={}",
                self.mem_kib, min_mem_kib, max_mem_kib
            )));
        }
        if !(min_iterations..=max_iterations).contains(&self.iterations) {
            return Err(CryptoError::Kdf(format!(
                "iterations {} out of allowed range {}..={}",
                self.iterations, min_iterations, max_iterations
            )));
        }
        if !(min_parallelism..=max_parallelism).contains(&self.parallelism) {
            return Err(CryptoError::Kdf(format!(
                "parallelism {} out of allowed range {}..={}",
                self.parallelism, min_parallelism, max_parallelism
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

/// Legacy v1 subkeys derived from the vault `MasterKey`.
///
/// **Deprecated for signing keys:** `signing_seed` was derived from the shared
/// `MasterKey` in v1, which prevented per-device signing key isolation and
/// revocation. New code MUST use [`derive_subkeys_for_epoch`] (returning
/// [`EpochSubkeys`] with only encryption/blob keys) together with
/// [`crate::signing::generate_signing_keypair`] for per-device Ed25519 keys.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DerivedSubkeys {
    pub enc_key: [u8; KEY_LEN],
    pub blob_key: [u8; KEY_LEN],
    /// Deprecated v1-compatibility seed; per-device keys MUST use `generate_signing_keypair()`.
    pub signing_seed: [u8; KEY_LEN],
}

/// Epoch-scoped encryption subkeys derived from a vault [`MasterKey`] via HKDF-SHA256.
///
/// Intentionally omits any signing key material: per-device Ed25519 keys MUST be
/// generated independently with [`crate::signing::generate_signing_keypair`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EpochSubkeys {
    pub enc_key: [u8; KEY_LEN],
    pub blob_key: [u8; KEY_LEN],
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

/// Derives legacy v1 domain-separated subkeys from the 256-bit vault master key using HKDF-SHA256.
///
/// Kept intact for v1 backwards compatibility; `signing_seed` is deprecated/v1-compat
/// and per-device keys MUST use [`crate::signing::generate_signing_keypair`].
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

/// Derives epoch-scoped `enc_key` and `blob_key` from `master_key` using HKDF-SHA256,
/// binding `key_epoch.to_be_bytes()` into both the HKDF salt and info strings.
///
/// Does NOT derive any signing key material from the shared `MasterKey`; per-device
/// signing keys MUST be generated independently via [`crate::signing::generate_signing_keypair`].
pub fn derive_subkeys_for_epoch(
    master_key: &MasterKey,
    key_epoch: u64,
) -> Result<EpochSubkeys, CryptoError> {
    let epoch_be = key_epoch.to_be_bytes();

    let mut salt = [0u8; 18 + 8];
    salt[..18].copy_from_slice(b"vaultnotes-kdf-v2\0");
    salt[18..].copy_from_slice(&epoch_be);
    let hk = Hkdf::<Sha256>::new(Some(&salt), master_key.as_bytes());

    let mut subkeys = EpochSubkeys {
        enc_key: [0u8; KEY_LEN],
        blob_key: [0u8; KEY_LEN],
    };

    let mut enc_info = [0u8; 22 + 8];
    enc_info[..22].copy_from_slice(b"vaultnotes/enc_key/v2\0");
    enc_info[22..].copy_from_slice(&epoch_be);
    hk.expand(&enc_info, &mut subkeys.enc_key)
        .map_err(|e| CryptoError::Kdf(format!("hkdf expand enc_key: {e}")))?;

    let mut blob_info = [0u8; 23 + 8];
    blob_info[..23].copy_from_slice(b"vaultnotes/blob_key/v2\0");
    blob_info[23..].copy_from_slice(&epoch_be);
    hk.expand(&blob_info, &mut subkeys.blob_key)
        .map_err(|e| CryptoError::Kdf(format!("hkdf expand blob_key: {e}")))?;

    Ok(subkeys)
}

/// Wraps a vault [`MasterKey`] under a [`Kek`] using v2 epoch-aware AEAD framing,
/// binding `vault_id` and `key_epoch` in domain-separated AAD (`purpose = "kek_wrap"`).
/// Rejects empty `vault_id`.
pub fn wrap_master_key_with_kek(
    vault_id: &[u8],
    key_epoch: u64,
    kek: &Kek,
    master_key: &MasterKey,
) -> Result<Vec<u8>, CryptoError> {
    if vault_id.is_empty() {
        return Err(CryptoError::Kdf("vault_id must not be empty".into()));
    }
    encrypt_v2(
        kek,
        key_epoch,
        vault_id,
        b"master_key",
        "kek_wrap",
        master_key.as_bytes(),
    )
}

/// Unwraps a vault [`MasterKey`] previously wrapped by [`wrap_master_key_with_kek`],
/// verifying `vault_id` and `key_epoch` in the v2 frame header and AEAD AAD.
/// Rejects empty `vault_id`.
pub fn unwrap_master_key_with_kek(
    vault_id: &[u8],
    key_epoch: u64,
    kek: &Kek,
    wrapped_master_key: &[u8],
) -> Result<MasterKey, CryptoError> {
    if vault_id.is_empty() {
        return Err(CryptoError::Kdf("vault_id must not be empty".into()));
    }
    let plain = decrypt_v2(
        kek,
        key_epoch,
        vault_id,
        b"master_key",
        "kek_wrap",
        wrapped_master_key,
    )?;
    MasterKey::from_bytes(&plain)
}

/// Re-wraps an existing wrapped [`MasterKey`] from `(old_key_epoch, old_kek)` to
/// `(new_key_epoch, new_kek)` under the same `vault_id`.
pub fn rewrap_master_key(
    vault_id: &[u8],
    old_key_epoch: u64,
    new_key_epoch: u64,
    old_kek: &Kek,
    new_kek: &Kek,
    wrapped_master_key: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let master_key =
        unwrap_master_key_with_kek(vault_id, old_key_epoch, old_kek, wrapped_master_key)?;
    wrap_master_key_with_kek(vault_id, new_key_epoch, new_kek, &master_key)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(params.validate_production().is_ok());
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
    fn production_kdf_bounds_reject_weak_and_oversized_budgets() {
        let mut p = fast_params();
        // Fast test params (1 MiB) pass test validate(), but must fail production bounds.
        assert!(p.validate().is_ok());
        assert!(p.validate_production().is_err());

        p.mem_kib = PROD_MIN_MEM_KIB - 1;
        assert!(p.validate_production().is_err());

        p.mem_kib = PROD_MIN_MEM_KIB;
        assert!(p.validate_production().is_ok());

        p.mem_kib = PROD_MAX_MEM_KIB + 1;
        assert!(p.validate_production().is_err());

        p.mem_kib = PROD_MAX_MEM_KIB;
        p.iterations = PROD_MAX_ITERATIONS + 1;
        assert!(p.validate_production().is_err());

        p.iterations = 3;
        p.parallelism = PROD_MAX_PARALLELISM + 1;
        assert!(p.validate_production().is_err());
    }

    #[test]
    fn wrong_passphrase_cannot_unwrap_master_key() {
        let params = fast_params();
        let kek_right = derive_kek("correct-passphrase", &params).unwrap();
        let kek_wrong = derive_kek("wrong-passphrase", &params).unwrap();
        assert_ne!(kek_right.as_bytes(), kek_wrong.as_bytes());

        let master = generate_master_key();
        let wrapped = wrap_master_key_with_kek(b"vault-1", 1, &kek_right, &master).unwrap();
        assert!(unwrap_master_key_with_kek(b"vault-1", 1, &kek_wrong, &wrapped).is_err());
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
    fn epoch_subkeys_separate_epochs_and_omit_signing_seed() {
        // Compile-time check that EpochSubkeys has only enc_key and blob_key (no signing_seed).
        let check_fields = |s: EpochSubkeys| -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
            let EpochSubkeys { enc_key, blob_key } = s;
            (enc_key, blob_key)
        };

        let master = generate_master_key();
        let e1a = derive_subkeys_for_epoch(&master, 1).unwrap();
        let e1b = derive_subkeys_for_epoch(&master, 1).unwrap();
        let e2 = derive_subkeys_for_epoch(&master, 2).unwrap();
        let v1 = derive_subkeys(&master).unwrap();

        assert_eq!(e1a.enc_key, e1b.enc_key);
        assert_eq!(e1a.blob_key, e1b.blob_key);

        // Epoch 1 != Epoch 2
        assert_ne!(e1a.enc_key, e2.enc_key);
        assert_ne!(e1a.blob_key, e2.blob_key);
        // enc_key != blob_key
        assert_ne!(e1a.enc_key, e1a.blob_key);
        // Epoch v2 keys differ from v1 legacy subkeys
        assert_ne!(e1a.enc_key, v1.enc_key);
        assert_ne!(e1a.blob_key, v1.blob_key);

        let (k1, k2) = check_fields(e1a);
        assert_ne!(k1, k2);
    }

    #[test]
    fn kek_wrap_unwrap_and_rewrap_roundtrip_and_rejects_wrong_epoch_or_vault() {
        let params = fast_params();
        let old_kek = derive_kek("old-passphrase", &params).unwrap();
        let new_kek = derive_kek("new-passphrase", &params).unwrap();
        let master = generate_master_key();
        let vault_id = b"vault-kek-test";

        // Empty vault_id must be rejected on wrap, unwrap, and rewrap.
        assert!(matches!(
            wrap_master_key_with_kek(b"", 1, &old_kek, &master),
            Err(CryptoError::Kdf(_))
        ));
        assert!(matches!(
            unwrap_master_key_with_kek(b"", 1, &old_kek, b"ignored"),
            Err(CryptoError::Kdf(_))
        ));
        assert!(matches!(
            rewrap_master_key(b"", 1, 2, &old_kek, &new_kek, b"ignored"),
            Err(CryptoError::Kdf(_))
        ));

        let wrapped = wrap_master_key_with_kek(vault_id, 1, &old_kek, &master).unwrap();
        let unwrapped = unwrap_master_key_with_kek(vault_id, 1, &old_kek, &wrapped).unwrap();
        assert_eq!(unwrapped.as_bytes(), master.as_bytes());

        // Wrong key_epoch, tampered epoch header, wrong vault_id, and wrong KEK must fail.
        assert!(matches!(
            unwrap_master_key_with_kek(vault_id, 2, &old_kek, &wrapped),
            Err(CryptoError::InvalidFrame(_))
        ));
        let mut tampered_epoch = wrapped.clone();
        tampered_epoch[1..9].copy_from_slice(&2u64.to_be_bytes());
        assert!(matches!(
            unwrap_master_key_with_kek(vault_id, 2, &old_kek, &tampered_epoch),
            Err(CryptoError::Decrypt)
        ));
        assert!(matches!(
            unwrap_master_key_with_kek(b"other-vault", 1, &old_kek, &wrapped),
            Err(CryptoError::Decrypt)
        ));
        assert!(matches!(
            unwrap_master_key_with_kek(vault_id, 1, &new_kek, &wrapped),
            Err(CryptoError::Decrypt)
        ));

        // Rewrap to epoch 2 under new_kek
        let rewrapped =
            rewrap_master_key(vault_id, 1, 2, &old_kek, &new_kek, &wrapped).unwrap();
        let unwrapped_v2 = unwrap_master_key_with_kek(vault_id, 2, &new_kek, &rewrapped).unwrap();
        assert_eq!(unwrapped_v2.as_bytes(), master.as_bytes());

        // Old epoch / old KEK cannot unwrap the rewrapped ciphertext.
        assert!(matches!(
            unwrap_master_key_with_kek(vault_id, 1, &new_kek, &rewrapped),
            Err(CryptoError::InvalidFrame(_))
        ));
        assert!(matches!(
            unwrap_master_key_with_kek(vault_id, 2, &old_kek, &rewrapped),
            Err(CryptoError::Decrypt)
        ));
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

        let mut epoch_subkeys = EpochSubkeys {
            enc_key: [0x44; KEY_LEN],
            blob_key: [0x55; KEY_LEN],
        };
        epoch_subkeys.zeroize();
        assert_eq!(epoch_subkeys.enc_key, [0u8; KEY_LEN]);
        assert_eq!(epoch_subkeys.blob_key, [0u8; KEY_LEN]);
    }
}
