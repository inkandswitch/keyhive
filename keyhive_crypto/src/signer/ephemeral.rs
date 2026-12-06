//! Ephemeral signers that are only valid for a short period of time.

use super::sync_signer::SyncSignerBasic;
use crate::{
    signature::Signature,
    signer::{SigningError, SigningKey},
    verifiable::Verifiable,
    verifying_key::VerifyingKey,
};
use alloc::boxed::Box;
use core::future::Future;
use tracing::instrument;

/// An ephemeral signer that never exposes its signing key.
///
/// This is a very specialized signer that only lives for the lifetime inside
/// a specified closure. This is useful for initial setup and delegation of a
/// [`Group`] or [`Document`], where the signing key should then be forgotten.
///
/// [`Document`]: https://docs.rs/keyhive_core/latest/keyhive_core/principal/document/struct.Document.html
/// [`Group`]: https://docs.rs/keyhive_core/latest/keyhive_core/principal/group/struct.Group.html
#[derive(Debug)]
pub struct EphemeralSigner(SigningKey);

impl EphemeralSigner {
    /// Run a closure with a randomly generated ephemeral key.
    ///
    /// # Arguments
    ///
    /// * `csprng` - A cryptographically secure random number generator.
    /// * `f` - A closure that takes the ephemeral verifying key and a signer.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rand::{rand_core::UnwrapErr, rngs::SysRng};
    /// use keyhive_crypto::signer::{async_signer::AsyncSigner, ephemeral::EphemeralSigner};
    ///
    /// let ((signature, returned_payload), _id) =
    ///     EphemeralSigner::with_signer(&mut UnwrapErr(SysRng), |_id, sk| {
    ///         let payload = vec![1, 2, 3];
    ///         let sig = sk.try_sign_bytes_sync_basic(payload.as_slice());
    ///         (sig, payload)
    ///     });
    ///
    /// assert!(signature.is_ok());
    /// assert_eq!(returned_payload, vec![1, 2, 3]);
    /// ```
    pub fn with_signer<T, R: rand::CryptoRng>(
        csprng: &mut R,
        f: impl FnOnce(VerifyingKey, Box<dyn SyncSignerBasic>) -> T,
    ) -> (T, VerifyingKey) {
        let signer = Self::generate(csprng);
        let id = signer.verifying_key();
        (f(id.clone(), Box::new(signer)), id)
    }

    /// Run an async closure with a randomly generated ephemeral key.
    ///
    /// ```
    /// # use rand::{rand_core::UnwrapErr, rngs::SysRng};
    /// use keyhive_crypto::signer::{ephemeral::EphemeralSigner, sync_signer::SyncSignerBasic};
    ///
    /// #[tokio::main(flavor = "current_thread")]
    /// async fn main() {
    ///     let mut csprng = UnwrapErr(SysRng);
    ///     let (fut, _id) = EphemeralSigner::with_signer_async(&mut csprng, |_id, sk| async move {
    ///         let payload = vec![1, 2, 3];
    ///         let sig = sk.try_sign_bytes_sync_basic(payload.as_slice());
    ///         (sig, payload)
    ///     }).await;
    ///
    ///     let (signature, returned_payload) = fut.await;
    ///
    ///     assert!(signature.is_ok());
    ///     assert_eq!(returned_payload, vec![1, 2, 3]);
    /// }
    /// ```
    pub async fn with_signer_async<T, R: rand::CryptoRng, Fut: Future<Output = T>>(
        csprng: &mut R,
        f: impl FnOnce(VerifyingKey, Box<dyn SyncSignerBasic>) -> Fut,
    ) -> (Fut, VerifyingKey) {
        let signer = Self::generate(csprng);
        let id = signer.verifying_key();
        (f(id.clone(), Box::new(signer)), id)
    }

    fn generate<R: rand::CryptoRng>(csprng: &mut R) -> Self {
        EphemeralSigner(super::generate_signing_key(csprng))
    }
}

impl SyncSignerBasic for EphemeralSigner {
    #[instrument(skip_all)]
    fn try_sign_bytes_sync_basic(&self, payload_bytes: &[u8]) -> Result<Signature, SigningError> {
        self.0.try_sign_bytes_sync_basic(payload_bytes)
    }
}

impl Verifiable for EphemeralSigner {
    fn verifying_key(&self) -> VerifyingKey {
        self.0.verifying_key().clone()
    }
}
