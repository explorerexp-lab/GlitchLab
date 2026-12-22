use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::CryptoError;

pub const FRAME_VERSION_V1: u8 = 0x01;
pub const FRAME_VERSION_V2: u8 = 0x02;
pub const EPOCH_LEN: usize = 8;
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

/// Fallibly builds domain-separated v1 AAD binding `vault_id`, `item_id`, and `purpose`.
pub fn try_build_aad(
    vault_id: &[u8],
    item_id: &[u8],
    purpose: &str,
) -> Result<Vec<u8>, CryptoError> {
    let vault_len = u32::try_from(vault_id.len())
        .map_err(|_| CryptoError::InvalidFrame("vault_id exceeds u32::MAX".into()))?;
    let item_len = u32::try_from(item_id.len())
        .map_err(|_| CryptoError::InvalidFrame("item_id exceeds u32::MAX".into()))?;
    let purpose_len = u32::try_from(purpose.len())
        .map_err(|_| CryptoError::InvalidFrame("purpose exceeds u32::MAX".into()))?;

    let total_len = 16usize
        .checked_add(4)
        .and_then(|n| n.checked_add(vault_id.len()))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(item_id.len()))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(purpose.len()))
        .ok_or_else(|| CryptoError::InvalidFrame("aad length overflow".into()))?;

    let mut aad = Vec::with_capacity(total_len);
    aad.extend_from_slice(b"vaultnotes-aad1\0");
    aad.extend_from_slice(&vault_len.to_be_bytes());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&item_len.to_be_bytes());
    aad.extend_from_slice(item_id);
    aad.extend_from_slice(&purpose_len.to_be_bytes());
    aad.extend_from_slice(purpose.as_bytes());
    Ok(aad)
}

/// Fallibly builds domain-separated v2 AAD binding `version`, `key_epoch`, `vault_id`, `item_id`, and `purpose`.
pub fn try_build_aad_v2(
    version: u8,
    key_epoch: u64,
    vault_id: &[u8],
    item_id: &[u8],
    purpose: &str,
) -> Result<Vec<u8>, CryptoError> {
    let vault_len = u32::try_from(vault_id.len())
        .map_err(|_| CryptoError::InvalidFrame("vault_id exceeds u32::MAX".into()))?;
    let item_len = u32::try_from(item_id.len())
        .map_err(|_| CryptoError::InvalidFrame("item_id exceeds u32::MAX".into()))?;
    let purpose_len = u32::try_from(purpose.len())
        .map_err(|_| CryptoError::InvalidFrame("purpose exceeds u32::MAX".into()))?;

    let total_len = 16usize
        .checked_add(1)
        .and_then(|n| n.checked_add(EPOCH_LEN))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(vault_id.len()))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(item_id.len()))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(purpose.len()))
        .ok_or_else(|| CryptoError::InvalidFrame("aad v2 length overflow".into()))?;

    let mut aad = Vec::with_capacity(total_len);
    aad.extend_from_slice(b"vaultnotes-aad2\0");
    aad.push(version);
    aad.extend_from_slice(&key_epoch.to_be_bytes());
    aad.extend_from_slice(&vault_len.to_be_bytes());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&item_len.to_be_bytes());
    aad.extend_from_slice(item_id);
    aad.extend_from_slice(&purpose_len.to_be_bytes());
    aad.extend_from_slice(purpose.as_bytes());
    Ok(aad)
}

/// Builds domain-separated v1 AAD binding vault_id, item_id, and purpose.
pub fn build_aad(vault_id: &[u8], item_id: &[u8], purpose: &str) -> Vec<u8> {
    match try_build_aad(vault_id, item_id, purpose) {
        Ok(aad) => aad,
        Err(err) => panic!("build_aad input exceeds limits: {err}"),
    }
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

/// Decrypts a v1 frame and returns the plaintext wrapped in `Zeroizing<Vec<u8>>`.
pub fn decrypt_v1_zeroizing(
    key: &[u8; 32],
    aad: &[u8],
    frame: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    decrypt_v1(key, aad, frame).map(Zeroizing::new)
}

/// Encrypts plaintext into an epoch-aware v2 frame:
/// `version(1) || key_epoch(8 BE) || nonce(24) || ciphertext || tag(16)`,
/// authenticating both `FRAME_VERSION_V2` and `key_epoch` inside the AEAD AAD.
pub fn encrypt_v2(
    key: &[u8; 32],
    key_epoch: u64,
    vault_id: &[u8],
    item_id: &[u8],
    purpose: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let aad = try_build_aad_v2(FRAME_VERSION_V2, key_epoch, vault_id, item_id, purpose)?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad: &aad })
        .map_err(|_| CryptoError::Encrypt)?;

    let total_len = 1usize
        .checked_add(EPOCH_LEN)
        .and_then(|n| n.checked_add(NONCE_LEN))
        .and_then(|n| n.checked_add(ciphertext.len()))
        .ok_or_else(|| CryptoError::InvalidFrame("frame length overflow".into()))?;

    let mut frame = Vec::with_capacity(total_len);
    frame.push(FRAME_VERSION_V2);
    frame.extend_from_slice(&key_epoch.to_be_bytes());
    frame.extend_from_slice(&nonce_bytes);
    frame.extend_from_slice(&ciphertext);
    Ok(frame)
}

/// Decrypts an epoch-aware v2 frame `version(1) || key_epoch(8 BE) || nonce(24) || ciphertext || tag(16)`,
/// verifying the frame version, `expected_epoch`, and AAD-authenticated metadata,
/// and returning plaintext wrapped in `Zeroizing<Vec<u8>>`.
pub fn decrypt_v2(
    key: &[u8; 32],
    expected_epoch: u64,
    vault_id: &[u8],
    item_id: &[u8],
    purpose: &str,
    frame: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if frame.is_empty() {
        return Err(CryptoError::InvalidFrame("empty frame".into()));
    }
    if frame[0] != FRAME_VERSION_V2 {
        return Err(CryptoError::InvalidFrame(format!(
            "unsupported frame version: 0x{:02x}",
            frame[0]
        )));
    }
    if frame.len() < 1 + EPOCH_LEN + NONCE_LEN + TAG_LEN {
        return Err(CryptoError::InvalidFrame("frame too short".into()));
    }

    let epoch_bytes: [u8; EPOCH_LEN] = frame[1..1 + EPOCH_LEN]
        .try_into()
        .map_err(|_| CryptoError::InvalidFrame("invalid key epoch header".into()))?;
    let frame_epoch = u64::from_be_bytes(epoch_bytes);
    if frame_epoch != expected_epoch {
        return Err(CryptoError::InvalidFrame(format!(
            "unexpected key epoch: expected {expected_epoch}, got {frame_epoch}"
        )));
    }

    let aad = try_build_aad_v2(FRAME_VERSION_V2, expected_epoch, vault_id, item_id, purpose)?;
    let nonce = XNonce::from_slice(&frame[1 + EPOCH_LEN..1 + EPOCH_LEN + NONCE_LEN]);
    let ciphertext = &frame[1 + EPOCH_LEN + NONCE_LEN..];

    let cipher = XChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad: &aad })
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(Zeroizing::new(plaintext))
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

        assert_eq!(try_build_aad(b"ab", b"c", "purpose").unwrap(), a);
    }

    #[test]
    fn try_build_aad_v2_is_domain_separated() {
        let v1 = try_build_aad(b"vault", b"item", "purpose").unwrap();
        let v2 = try_build_aad_v2(FRAME_VERSION_V2, 1, b"vault", b"item", "purpose").unwrap();
        assert_ne!(v1, v2);

        let v2_other_ver =
            try_build_aad_v2(FRAME_VERSION_V1, 1, b"vault", b"item", "purpose").unwrap();
        assert_ne!(v2, v2_other_ver);

        let v2_other_epoch =
            try_build_aad_v2(FRAME_VERSION_V2, 2, b"vault", b"item", "purpose").unwrap();
        assert_ne!(v2, v2_other_epoch);

        let split_a = try_build_aad_v2(FRAME_VERSION_V2, 1, b"ab", b"c", "purpose").unwrap();
        let split_b = try_build_aad_v2(FRAME_VERSION_V2, 1, b"a", b"bc", "purpose").unwrap();
        assert_ne!(split_a, split_b);

        let split_c = try_build_aad_v2(FRAME_VERSION_V2, 1, b"vault", b"item", "ab").unwrap();
        let split_d = try_build_aad_v2(FRAME_VERSION_V2, 1, b"vault", b"itema", "b").unwrap();
        assert_ne!(split_c, split_d);
    }

    #[test]
    fn decrypt_v1_zeroizing_roundtrip_and_errors() {
        let key = [0x24u8; 32];
        let aad = try_build_aad(b"vault-z", b"item-z", "note_body").unwrap();
        let frame = encrypt_v1(&key, &aad, b"zeroized plaintext").unwrap();

        let plain = decrypt_v1_zeroizing(&key, &aad, &frame).unwrap();
        assert_eq!(&*plain, b"zeroized plaintext");

        let wrong_aad = try_build_aad(b"vault-z", b"item-other", "note_body").unwrap();
        assert!(matches!(
            decrypt_v1_zeroizing(&key, &wrong_aad, &frame),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn v2_roundtrip_empty_and_nonempty_plaintext() {
        let key = [0x7Au8; 32];
        let epoch = 42u64;
        for pt in [b"".as_slice(), b"hello v2".as_slice(), &[0xCD; 4096]] {
            let frame =
                encrypt_v2(&key, epoch, b"vault-1", b"item-1", "note_body", pt).unwrap();
            assert_eq!(frame[0], FRAME_VERSION_V2);
            assert_eq!(&frame[1..1 + EPOCH_LEN], &epoch.to_be_bytes());
            assert_eq!(
                frame.len(),
                1 + EPOCH_LEN + NONCE_LEN + pt.len() + TAG_LEN
            );

            let decrypted =
                decrypt_v2(&key, epoch, b"vault-1", b"item-1", "note_body", &frame).unwrap();
            assert_eq!(&*decrypted, pt);
        }
    }

    #[test]
    fn v2_rejects_tampered_version_and_short_frames() {
        let key = [0x7Au8; 32];
        let epoch = 1u64;
        let mut frame =
            encrypt_v2(&key, epoch, b"v", b"i", "p", b"secret-v2").unwrap();

        assert!(matches!(
            decrypt_v2(&key, epoch, b"v", b"i", "p", &[]),
            Err(CryptoError::InvalidFrame(_))
        ));

        assert!(matches!(
            decrypt_v2(
                &key,
                epoch,
                b"v",
                b"i",
                "p",
                &frame[..1 + EPOCH_LEN + NONCE_LEN + TAG_LEN - 1],
            ),
            Err(CryptoError::InvalidFrame(_))
        ));

        for bad_ver in [0x00u8, FRAME_VERSION_V1, 0xFFu8] {
            frame[0] = bad_ver;
            assert!(matches!(
                decrypt_v2(&key, epoch, b"v", b"i", "p", &frame),
                Err(CryptoError::InvalidFrame(_))
            ));
        }
    }

    #[test]
    fn v2_rejects_tampered_epoch_header_and_wrong_expected_epoch() {
        let key = [0x55u8; 32];
        let epoch = 7u64;
        let frame =
            encrypt_v2(&key, epoch, b"vault-1", b"note-1", "note_body", b"epoch-bound").unwrap();

        // Valid epoch-7 frame rejected when caller expects epoch 8.
        assert!(matches!(
            decrypt_v2(&key, 8, b"vault-1", b"note-1", "note_body", &frame),
            Err(CryptoError::InvalidFrame(_))
        ));

        // Tamper epoch header bytes from 7 to 8.
        let mut tampered_header = frame.clone();
        tampered_header[1..1 + EPOCH_LEN].copy_from_slice(&8u64.to_be_bytes());

        // Rejected against expected epoch 7 via header check.
        assert!(matches!(
            decrypt_v2(
                &key,
                7,
                b"vault-1",
                b"note-1",
                "note_body",
                &tampered_header,
            ),
            Err(CryptoError::InvalidFrame(_))
        ));

        // Even if caller passes expected epoch 8 matching the tampered header,
        // AEAD authentication must reject because epoch 7 was bound in the AAD.
        assert!(matches!(
            decrypt_v2(
                &key,
                8,
                b"vault-1",
                b"note-1",
                "note_body",
                &tampered_header,
            ),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn v2_rejects_wrong_aad_and_tampered_payload() {
        let key = [0x33u8; 32];
        let wrong_key = [0x34u8; 32];
        let epoch = 3u64;
        let frame =
            encrypt_v2(&key, epoch, b"vault-a", b"note-1", "note_body", b"classified v2").unwrap();

        // Wrong key
        assert!(matches!(
            decrypt_v2(&wrong_key, epoch, b"vault-a", b"note-1", "note_body", &frame),
            Err(CryptoError::Decrypt)
        ));

        // Wrong AAD fields
        assert!(matches!(
            decrypt_v2(&key, epoch, b"vault-b", b"note-1", "note_body", &frame),
            Err(CryptoError::Decrypt)
        ));
        assert!(matches!(
            decrypt_v2(&key, epoch, b"vault-a", b"note-2", "note_body", &frame),
            Err(CryptoError::Decrypt)
        ));
        assert!(matches!(
            decrypt_v2(&key, epoch, b"vault-a", b"note-1", "blob_chunk", &frame),
            Err(CryptoError::Decrypt)
        ));

        // Tampered nonce
        let mut bad_nonce = frame.clone();
        bad_nonce[1 + EPOCH_LEN] ^= 0x01;
        assert!(matches!(
            decrypt_v2(&key, epoch, b"vault-a", b"note-1", "note_body", &bad_nonce),
            Err(CryptoError::Decrypt)
        ));

        // Tampered ciphertext / tag
        let mut bad_tag = frame.clone();
        let last = bad_tag.len() - 1;
        bad_tag[last] ^= 0x80;
        assert!(matches!(
            decrypt_v2(&key, epoch, b"vault-a", b"note-1", "note_body", &bad_tag),
            Err(CryptoError::Decrypt)
        ));
    }
}
