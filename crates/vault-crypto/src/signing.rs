use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CryptoError;

#[derive(Clone)]
pub struct DeviceKeypair {
    pub signing_key: SigningKey,
}

impl ZeroizeOnDrop for DeviceKeypair {}

impl DeviceKeypair {
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn pubkey_bytes(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }

    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        Self::from_seed_zeroizing(&mut seed)
    }

    /// Constructs a `DeviceKeypair` from `seed` and zeroizes the caller's seed buffer in place.
    pub fn from_seed_zeroizing(seed: &mut [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        seed.zeroize();
        Self { signing_key }
    }
}

pub fn generate_signing_keypair() -> DeviceKeypair {
    let signing_key = SigningKey::generate(&mut OsRng);
    DeviceKeypair { signing_key }
}

pub fn sign_bytes(keypair: &DeviceKeypair, message: &[u8]) -> [u8; 64] {
    keypair.signing_key.sign(message).to_bytes()
}

pub fn verify_signature(pubkey: &[u8], message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    let pk_bytes: [u8; 32] = pubkey
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| CryptoError::InvalidPublicKey)?;

    let sig_bytes: [u8; 64] = signature
        .try_into()
        .map_err(|_| CryptoError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);

    vk.verify_strict(message, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_from_seed_and_sign_verify() {
        let seed = [0x5Au8; 32];
        let kp1 = DeviceKeypair::from_seed(seed);
        let kp2 = DeviceKeypair::from_seed(seed);
        assert_eq!(kp1.pubkey_bytes(), kp2.pubkey_bytes());

        let msg = b"vaultnotes-op-v1-test";
        let sig = sign_bytes(&kp1, msg);
        assert!(verify_signature(&kp1.pubkey_bytes(), msg, &sig).is_ok());
    }

    #[test]
    fn rejects_invalid_pubkey_and_signature_lengths() {
        let kp = generate_signing_keypair();
        let msg = b"payload";
        let sig = sign_bytes(&kp, msg);
        let pk = kp.pubkey_bytes();

        for bad_pk in [&[][..], &[0u8; 31][..], &[0u8; 33][..]] {
            assert!(matches!(
                verify_signature(bad_pk, msg, &sig),
                Err(CryptoError::InvalidKeyLength)
            ));
        }

        for bad_sig in [&[][..], &[0u8; 63][..], &[0u8; 65][..]] {
            assert!(matches!(
                verify_signature(&pk, msg, bad_sig),
                Err(CryptoError::InvalidSignature)
            ));
        }
    }

    #[test]
    fn rejects_tampered_message_sig_wrong_key_and_small_order_key() {
        let kp = generate_signing_keypair();
        let other = generate_signing_keypair();
        let msg = b"canonical-op-bytes";
        let sig = sign_bytes(&kp, msg);

        assert!(matches!(
            verify_signature(&kp.pubkey_bytes(), b"tampered-op-bytes", &sig),
            Err(CryptoError::InvalidSignature)
        ));

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(matches!(
            verify_signature(&kp.pubkey_bytes(), msg, &bad_sig),
            Err(CryptoError::InvalidSignature)
        ));

        assert!(matches!(
            verify_signature(&other.pubkey_bytes(), msg, &sig),
            Err(CryptoError::InvalidSignature)
        ));

        // Identity point (small-order public key: y = 1, x = 0) must be rejected by verify_strict.
        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 1;
        let trivial_sig = [0u8; 64];
        assert!(matches!(
            verify_signature(&identity_pk, msg, &trivial_sig),
            Err(CryptoError::InvalidSignature)
        ));

        // Non-canonical S (high bit set / >= group order L) must be rejected.
        let mut malleable_sig = sig;
        malleable_sig[63] |= 0x80;
        assert!(matches!(
            verify_signature(&kp.pubkey_bytes(), msg, &malleable_sig),
            Err(CryptoError::InvalidSignature)
        ));
    }

    #[test]
    fn from_seed_zeroizing_wipes_caller_buffer_and_matches_from_seed() {
        let original = [0x9Cu8; 32];
        let expected = DeviceKeypair::from_seed(original);

        let mut buf = original;
        let kp = DeviceKeypair::from_seed_zeroizing(&mut buf);
        assert_eq!(buf, [0u8; 32]);
        assert_eq!(kp.pubkey_bytes(), expected.pubkey_bytes());

        let msg = b"zeroizing-seed-test";
        let sig = sign_bytes(&kp, msg);
        assert!(verify_signature(&kp.pubkey_bytes(), msg, &sig).is_ok());
    }

    #[test]
    fn device_keypair_implements_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<SigningKey>();
        assert_zeroize_on_drop::<DeviceKeypair>();
    }

    #[test]
    fn rejects_invalid_curve_point_pubkey() {
        let kp = generate_signing_keypair();
        let msg = b"curve-point-check";
        let sig = sign_bytes(&kp, msg);

        // Find a 32-byte value that fails Edwards point decompression.
        let invalid_point = (0u8..=255)
            .map(|b| {
                let mut bytes = [0u8; 32];
                bytes[0] = b;
                bytes
            })
            .find(|bytes| VerifyingKey::from_bytes(bytes).is_err())
            .expect("must find non-curve-point 32-byte encoding");

        assert!(matches!(
            verify_signature(&invalid_point, msg, &sig),
            Err(CryptoError::InvalidPublicKey)
        ));
    }
}
