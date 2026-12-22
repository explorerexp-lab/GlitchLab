pub mod cipher;
pub mod kdf;
pub mod recovery;
pub mod signing;

pub use cipher::{
    build_aad, decrypt_v1, decrypt_v1_zeroizing, decrypt_v2, encrypt_v1, encrypt_v2,
    try_build_aad, try_build_aad_v2, CipherEnvelope, EPOCH_LEN, FRAME_VERSION_V1,
    FRAME_VERSION_V2, NONCE_LEN, TAG_LEN,
};
pub use kdf::{
    derive_kek, derive_subkeys, derive_subkeys_for_epoch, generate_master_key, rewrap_master_key,
    unwrap_master_key_with_kek, wrap_master_key_with_kek, DerivedSubkeys, EpochSubkeys, KdfParams,
    Kek, MasterKey, KEY_LEN, SALT_LEN,
};
pub use recovery::{
    generate_recovery_phrase, generate_recovery_phrase_zeroizing, recover_master_key,
    recover_master_key_for_epoch, wrap_master_key_with_recovery,
    wrap_master_key_with_recovery_for_epoch,
};
pub use signing::{generate_signing_keypair, sign_bytes, verify_signature, DeviceKeypair};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("kdf error: {0}")]
    Kdf(String),
    #[error("aead encryption failed")]
    Encrypt,
    #[error("aead decryption failed")]
    Decrypt,
    #[error("invalid frame format: {0}")]
    InvalidFrame(String),
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("recovery phrase error: {0}")]
    Recovery(String),
}
