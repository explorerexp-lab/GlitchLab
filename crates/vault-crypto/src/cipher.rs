use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::rngs::OsRng;
use rand::RngCore;

use crate::CryptoError;

pub const FRAME_VERSION_V1: u8 = 0x01;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherEnvelope {
    pub version: u8,
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl CipherEnvelope {
    /// Parses a v1 frame `version(1) || nonce(24) || ciphertext || tag(16)`.
    pub fn from_frame(frame: &[u8]) -> Result<Self, CryptoError> {
        if frame.is_empty() {
            return Err(CryptoError::InvalidFrame("empty frame".into()));
        }
        if frame[0] != FRAME_VERSION_V1 {
            return Err(CryptoError::InvalidFrame(format!(
                "unsupported frame version: 0x{:02x}",
                frame[0]
            )));
        }
        if frame.len() < 1 + NONCE_LEN + TAG_LEN {
            return Err(CryptoError::InvalidFrame("frame too short".into()));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&frame[1..1 + NONCE_LEN]);
        let ciphertext = frame[1 + NONCE_LEN..].to_vec();
        Ok(Self {
            version: frame[0],
            nonce,
            ciphertext,
        })
    }

    /// Serializes this envelope back into wire frame bytes.
    pub fn to_frame(&self) -> Result<Vec<u8>, CryptoError> {
        if self.version != FRAME_VERSION_V1 {
            return Err(CryptoError::InvalidFrame(format!(
                "unsupported frame version: 0x{:02x}",
                self.version
            )));
        }
        if self.ciphertext.len() < TAG_LEN {
            return Err(CryptoError::InvalidFrame("ciphertext missing auth tag".into()));
        }
        let mut frame = Vec::with_capacity(1 + NONCE_LEN + self.ciphertext.len());
        frame.push(self.version);
        frame.extend_from_slice(&self.nonce);
        frame.extend_from_slice(&self.ciphertext);
        Ok(frame)
    }
}

/// Builds domain-separated AAD binding vault_id, item_id, and purpose.
pub fn build_aad(vault_id: &[u8], item_id: &[u8], purpose: &str) -> Vec<u8> {
    let vault_len = u32::try_from(vault_id.len()).expect("vault_id exceeds u32::MAX");
    let item_len = u32::try_from(item_id.len()).expect("item_id exceeds u32::MAX");
    let purpose_len = u32::try_from(purpose.len()).expect("purpose exceeds u32::MAX");

    let mut aad = Vec::with_capacity(
        16 + 4 + vault_id.len() + 4 + item_id.len() + 4 + purpose.len(),
    );
    aad.extend_from_slice(b"vaultnotes-aad1\0");
    aad.extend_from_slice(&vault_len.to_be_bytes());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&item_len.to_be_bytes());
    aad.extend_from_slice(item_id);
    aad.extend_from_slice(&purpose_len.to_be_bytes());
    aad.extend_from_slice(purpose.as_bytes());
    aad
}

/// Encrypts plaintext into `version(1) || nonce(24) || ciphertext || tag(16)`.
pub fn encrypt_v1(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::Encrypt)?;

    let mut frame = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    frame.push(FRAME_VERSION_V1);
    frame.extend_from_slice(&nonce_bytes);
    frame.extend_from_slice(&ciphertext);
    Ok(frame)
}

/// Decrypts a v1 frame `version(1) || nonce(24) || ciphertext || tag(16)`.
pub fn decrypt_v1(key: &[u8; 32], aad: &[u8], frame: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if frame.is_empty() {
        return Err(CryptoError::InvalidFrame("empty frame".into()));
    }
    if frame[0] != FRAME_VERSION_V1 {
        return Err(CryptoError::InvalidFrame(format!(
            "unsupported frame version: 0x{:02x}",
            frame[0]
        )));
    }
    if frame.len() < 1 + NONCE_LEN + TAG_LEN {
        return Err(CryptoError::InvalidFrame("frame too short".into()));
    }
    let nonce = XNonce::from_slice(&frame[1..1 + NONCE_LEN]);
    let ciphertext = &frame[1 + NONCE_LEN..];

    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_empty_and_nonempty_plaintext() {
        let key = [0x42u8; 32];
        let aad = build_aad(b"vault-1", b"item-1", "note_body");

        for pt in [b"".as_slice(), b"hello world".as_slice(), &[0xAB; 4096]] {
            let frame = encrypt_v1(&key, &aad, pt).unwrap();
            assert_eq!(frame[0], FRAME_VERSION_V1);
            assert_eq!(frame.len(), 1 + NONCE_LEN + pt.len() + TAG_LEN);

            let env = CipherEnvelope::from_frame(&frame).unwrap();
            assert_eq!(env.version, FRAME_VERSION_V1);
            assert_eq!(env.to_frame().unwrap(), frame);

            let decrypted = decrypt_v1(&key, &aad, &frame).unwrap();
            assert_eq!(decrypted, pt);
        }
    }

    #[test]
    fn fresh_nonce_per_encryption() {
        let key = [0x11u8; 32];
        let aad = build_aad(b"vault", b"item", "note");
        let f1 = encrypt_v1(&key, &aad, b"same plaintext").unwrap();
        let f2 = encrypt_v1(&key, &aad, b"same plaintext").unwrap();
        assert_ne!(&f1[1..1 + NONCE_LEN], &f2[1..1 + NONCE_LEN]);
        assert_ne!(f1, f2);
    }

    #[test]
    fn rejects_invalid_version_and_short_frames() {
        let key = [0x42u8; 32];
        let aad = build_aad(b"v", b"i", "p");
        let mut frame = encrypt_v1(&key, &aad, b"secret").unwrap();

        // Empty frame
        assert!(matches!(
            decrypt_v1(&key, &aad, &[]),
            Err(CryptoError::InvalidFrame(_))
        ));

        // Truncated v1 frame (missing tag byte)
        assert!(matches!(
            decrypt_v1(&key, &aad, &frame[..1 + NONCE_LEN + TAG_LEN - 1]),
            Err(CryptoError::InvalidFrame(_))
        ));

        // Tampered version byte (0x00 and 0x02)
        for bad_ver in [0x00u8, 0x02u8, 0xFFu8] {
            frame[0] = bad_ver;
            assert!(matches!(
                decrypt_v1(&key, &aad, &frame),
                Err(CryptoError::InvalidFrame(_))
            ));
            assert!(matches!(
                CipherEnvelope::from_frame(&frame),
                Err(CryptoError::InvalidFrame(_))
            ));
        }
    }

    #[test]
    fn rejects_tampered_nonce_ciphertext_tag_key_and_aad() {
        let key = [0x42u8; 32];
        let wrong_key = [0x43u8; 32];
        let aad = build_aad(b"vault-a", b"note-1", "note_body");
        let frame = encrypt_v1(&key, &aad, b"classified note body").unwrap();

        // Tampered nonce
        let mut bad_nonce = frame.clone();
        bad_nonce[1] ^= 0x01;
        assert!(matches!(
            decrypt_v1(&key, &aad, &bad_nonce),
            Err(CryptoError::Decrypt)
        ));

        // Tampered ciphertext byte
        let mut bad_ct = frame.clone();
        bad_ct[1 + NONCE_LEN] ^= 0x01;
        assert!(matches!(
            decrypt_v1(&key, &aad, &bad_ct),
            Err(CryptoError::Decrypt)
        ));

        // Tampered Poly1305 tag (last byte)
        let mut bad_tag = frame.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        assert!(matches!(
            decrypt_v1(&key, &aad, &bad_tag),
            Err(CryptoError::Decrypt)
        ));

        // Wrong key
        assert!(matches!(
            decrypt_v1(&wrong_key, &aad, &frame),
            Err(CryptoError::Decrypt)
        ));

        // Wrong AAD (different vault_id, item_id, or purpose)
        for wrong_aad in [
            build_aad(b"vault-b", b"note-1", "note_body"),
            build_aad(b"vault-a", b"note-2", "note_body"),
            build_aad(b"vault-a", b"note-1", "blob_chunk"),
            b"".to_vec(),
        ] {
            assert!(matches!(
                decrypt_v1(&key, &wrong_aad, &frame),
                Err(CryptoError::Decrypt)
            ));
        }
    }

    #[test]
    fn aad_is_domain_separated_without_boundary_ambiguity() {
        let a = build_aad(b"ab", b"c", "purpose");
        let b = build_aad(b"a", b"bc", "purpose");
        assert_ne!(a, b);

        let c = build_aad(b"vault", b"item", "ab");
        let d = build_aad(b"vault", b"itema", "b");
        assert_ne!(c, d);
    }
}
