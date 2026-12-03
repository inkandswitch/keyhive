//! Traits for types that have verifying keys.

use crate::{identifier::Identifier, signer::SigningKey};

/// Trait for types that have a verifying key.
///
/// This has multiple uses, including:
/// - Retrieving a verifying key from a [`SigningKey`].
/// - Getting the verifying key for a principal.
/// - Extracting the issuer's key from a [`Verified`][crate::verified::Verified] statement.
pub trait Verifiable {
    /// The verifying key for [`Self`], as the [`Identifier`] it names.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rand::{rand_core::UnwrapErr, rngs::SysRng};
    /// use keyhive_crypto::{
    ///     identifier::Identifier,
    ///     signer::{memory::MemorySigner, SigningKey},
    ///     verifiable::Verifiable
    /// };
    ///
    /// let mut csprng = UnwrapErr(SysRng);
    ///
    /// // ML-DSA-44 signing key
    /// let sk = SigningKey::from_seed(&[7; 32].into());
    /// assert_eq!(sk.verifying_key().as_bytes().len(), Identifier::LEN);
    ///
    /// // MemorySigner
    /// let signer = MemorySigner::generate(&mut csprng);
    /// assert_eq!(signer.verifying_key().as_bytes().len(), Identifier::LEN);
    ///
    /// // A statement it signed
    /// let signed = keyhive_crypto::verified::Verified::sign_sync(
    ///     &keyhive_crypto::bytes::Bytes::from(vec![1u8, 2, 3]),
    ///     &signer,
    /// )
    /// .unwrap();
    /// assert_eq!(signed.verifying_key(), signer.verifying_key());
    /// ```
    fn verifying_key(&self) -> Identifier;
}

impl Verifiable for SigningKey {
    fn verifying_key(&self) -> Identifier {
        Identifier::from(self)
    }
}
