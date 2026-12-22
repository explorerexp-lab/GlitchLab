pub mod cipher;
pub mod kdf;
pub mod recovery;
pub mod signing;

pub use cipher::{
    build_aad, decrypt_v1, encrypt_v1, CipherEnvelope, FRAME_VERSION_V1, NONCE_LEN, TAG_LEN,
};
pub use kdf::{
    derive_kek, derive_subkeys, generate_master_key, DerivedSubkeys, KdfParams, Kek, MasterKey,
    KEY_LEN, SALT_LEN,
};
pub use recovery::{
    generate_recovery_phrase, recover_master_key, wrap_master_key_with_recovery,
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
    #[error("invalid signature")]
    InvalidSignature,
    #[error("recovery phrase error: {0}")]
    Recovery(String),
}
