//! Traits for types that have verifying keys.

use crate::{signer::SigningKey, verifying_key::VerifyingKey};

/// Trait for types that have a verifying key.
///
/// This has multiple uses, including:
/// - Retrieving a verifying key from a [`SigningKey`].
/// - Getting the verifying key for a principal.
/// - Extracting the issuer's key from a [`Verified`][crate::verified::Verified] statement.
pub trait Verifiable {
    /// The verifying key for [`Self`], as the [`VerifyingKey`] it names.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rand::{rand_core::UnwrapErr, rngs::SysRng};
    /// use keyhive_crypto::{
    ///     verifying_key::VerifyingKey,
    ///     signer::{memory::MemorySigner, SigningKey},
    ///     verifiable::Verifiable
    /// };
    ///
    /// let mut csprng = UnwrapErr(SysRng);
    ///
    /// // A composite ML-DSA-65 / ECDSA P-384 signing key
    /// let sk = SigningKey::from_seed(&[7; 32]);
    /// assert_eq!(sk.verifying_key().as_bytes().len(), VerifyingKey::LEN);
    ///
    /// // MemorySigner
    /// let signer = MemorySigner::generate(&mut csprng);
    /// assert_eq!(signer.verifying_key().as_bytes().len(), VerifyingKey::LEN);
    ///
    /// // A statement it signed
    /// let signed = keyhive_crypto::verified::Verified::sign_sync(
    ///     &keyhive_crypto::bytes::Bytes::from(vec![1u8, 2, 3]),
    ///     &signer,
    /// )
    /// .unwrap();
    /// assert_eq!(signed.verifying_key(), signer.verifying_key());
    /// ```
    fn verifying_key(&self) -> VerifyingKey;
}

impl Verifiable for SigningKey {
    fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(self)
    }
}
