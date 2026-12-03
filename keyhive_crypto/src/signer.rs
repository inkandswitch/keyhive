//! Signer traits and implementations.

pub mod async_signer;
pub mod ephemeral;
pub mod memory;
pub mod sync_signer;

use ml_dsa::MlDsa44;
use zeroize::Zeroizing;

/// An in-memory ML-DSA-44 signing key.
///
/// Built from its 32-byte seed ([`SigningKey::from_seed`]), the form FIPS 204
/// recommends storing. Wiped on drop.
pub type SigningKey = ml_dsa::SigningKey<MlDsa44>;

/// A fresh [`SigningKey`] from a random 32-byte seed. The seed is wiped once
/// the key is built.
pub fn generate_signing_key<R: rand::CryptoRng>(csprng: &mut R) -> SigningKey {
    let mut seed = Zeroizing::new([0u8; 32]);
    csprng.fill_bytes(seed.as_mut_slice());
    SigningKey::from_seed(<&ml_dsa::Seed>::from(&*seed))
}

/// Why a signer could not sign.
#[derive(Debug, thiserror::Error)]
pub enum SigningError {
    /// ML-DSA signing failed, such as its rejection sampling giving up.
    #[error("Signing failed: {0}")]
    SigningFailed(#[from] ml_dsa::Error),

    /// A signer outside this process (WebCrypto, an HSM, a KMS) could not
    /// sign: locked, unplugged, or refused.
    #[error("The signer could not sign")]
    Unavailable,
}
