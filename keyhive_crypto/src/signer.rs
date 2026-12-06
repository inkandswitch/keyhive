//! Signer traits and implementations.

pub mod async_signer;
pub mod ephemeral;
pub mod memory;
pub mod sync_signer;

#[cfg(test)]
pub(crate) mod test_vectors;

use crate::{
    context::Context,
    signature::{message_representative, Signature, LABEL},
    verifying_key::VerifyingKey,
};
use alloc::boxed::Box;
use core::fmt;
use ml_dsa::{Keypair as _, MlDsa65};
use p384::{
    ecdsa::signature::Signer as _,
    elliptic_curve::{
        array::{typenum::U72, Array},
        ops::Reduce,
    },
    NonZeroScalar, Scalar,
};
use zeroize::{Zeroize, Zeroizing};

/// An in-memory composite `MLDSA65-ECDSA-P384-SHA512` signing key.
///
/// Built from a 32-byte seed ([`SigningKey::from_seed`]), the form to store
/// it in. The seed expands under [`Context::SIGNING_KEY_SEED`] to the
/// ML-DSA-65 seed (FIPS 204 `ξ`) and the ECDSA P-384 scalar. Signing is
/// deterministic: ML-DSA's deterministic variant, and RFC 6979 for ECDSA.
/// The seed and both secret keys are wiped on drop.
#[derive(Clone)]
pub struct SigningKey {
    seed: Box<[u8; 32]>,
    ml_dsa: ml_dsa::SigningKey<MlDsa65>,
    ecdsa: p384::ecdsa::SigningKey,
    verifying_key: VerifyingKey,
}

impl SigningKey {
    /// The key for a 32-byte seed. The same seed always gives the same key.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut ml_dsa_seed = Zeroizing::new(ml_dsa::Seed::default());
        let mut wide = Zeroizing::new(Array::<u8, U72>::default());
        let mut xof = Context::SIGNING_KEY_SEED
            .hasher()
            .update(seed)
            .finalize_xof();
        xof.fill(ml_dsa_seed.as_mut_slice());
        xof.fill(wide.as_mut_slice());

        let ml_dsa = ml_dsa::SigningKey::from_seed(&ml_dsa_seed);
        let scalar = Option::<NonZeroScalar>::from(NonZeroScalar::new(<Scalar as Reduce<
            Array<u8, U72>,
        >>::reduce(&wide)))
        .expect("a uniform 72-byte input reduces to zero with probability 2⁻³⁸⁴");
        let ecdsa = p384::ecdsa::SigningKey::from(scalar);

        let mut encoded = [0u8; VerifyingKey::LEN];
        encoded[..VerifyingKey::ML_DSA_LEN]
            .copy_from_slice(ml_dsa.verifying_key().encode().as_slice());
        encoded[VerifyingKey::ML_DSA_LEN..]
            .copy_from_slice(ecdsa.verifying_key().to_sec1_point(false).as_bytes());

        Self {
            seed: Box::new(*seed),
            ml_dsa,
            ecdsa,
            verifying_key: VerifyingKey::from_checked(&encoded),
        }
    }

    /// The 32-byte seed this key was made from: the form to store it in.
    ///
    /// <div class="warning">
    ///
    /// This is the signing key. Keep it secret and wipe copies of it.
    ///
    /// </div>
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// The composite verifying key.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Sign as a hedged signer (such as WebCrypto) would: ML-DSA-65's hedged
    /// variant with `rnd` as its per-signature randomness (FIPS 204
    /// Algorithm 2), and RFC 6979 for ECDSA. The signature differs from
    /// [`SyncSignerBasic`](sync_signer::SyncSignerBasic)'s and verifies just
    /// as well.
    ///
    /// # Errors
    ///
    /// [`SigningError::SigningFailed`] if ECDSA signing fails.
    pub fn sign_hedged(&self, message: &[u8], rnd: &[u8; 32]) -> Result<Signature, SigningError> {
        let representative = message_representative(message);
        let context_len = u8::try_from(LABEL.len()).expect("the label is short");
        let ml_dsa = self
            .ml_dsa
            .expanded_key()
            .sign_internal(&[&[0, context_len], LABEL, &representative], &(*rnd).into());
        let ecdsa: p384::ecdsa::Signature = self.ecdsa.try_sign(&representative)?;
        Ok(Signature::from_parts(&ml_dsa, &ecdsa))
    }

    /// Sign the message representative of `message` with both halves.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Signature, SigningError> {
        let representative = message_representative(message);
        let ml_dsa = self
            .ml_dsa
            .expanded_key()
            .sign_deterministic(&representative, LABEL)?;
        let ecdsa: p384::ecdsa::Signature = self.ecdsa.try_sign(&representative)?;
        Ok(Signature::from_parts(&ml_dsa, &ecdsa))
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// The verifying key; the secrets are redacted.
impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying_key", &self.verifying_key)
            .finish_non_exhaustive()
    }
}

/// A fresh [`SigningKey`] from a random 32-byte seed. The seed is wiped once
/// the key is built.
pub fn generate_signing_key<R: rand::CryptoRng + ?Sized>(csprng: &mut R) -> SigningKey {
    let mut seed = Zeroizing::new([0u8; 32]);
    csprng.fill_bytes(seed.as_mut_slice());
    SigningKey::from_seed(&seed)
}

/// Why a signer could not sign.
#[derive(Debug, thiserror::Error)]
pub enum SigningError {
    /// ML-DSA or ECDSA signing failed, such as ML-DSA's rejection sampling
    /// giving up.
    #[error("Signing failed: {0}")]
    SigningFailed(#[from] ml_dsa::Error),

    /// A signer outside this process (WebCrypto, an HSM, a KMS) could not
    /// sign: locked, unplugged, or refused.
    #[error("The signer could not sign")]
    Unavailable,
}
