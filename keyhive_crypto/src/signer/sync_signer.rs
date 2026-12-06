//! Low-level synchronous signer primitives.
//!
//! [`SyncSignerBasic`] signs bytes synchronously, for a key held in memory
//! (such as [`EphemeralSigner`](crate::signer::ephemeral::EphemeralSigner)).
//! Every signer also implements
//! [`AsyncSigner<F>`](crate::signer::async_signer::AsyncSigner), and
//! [`MemorySigner`](crate::signer::memory::MemorySigner) has synchronous
//! convenience methods.

use crate::{
    signature::Signature,
    signer::{async_signer::AsyncSigner, SigningError, SigningKey},
};
use future_form::{future_form, FutureForm, Local, Sendable};
use tracing::instrument;

/// Implement [`AsyncSigner<F>`] for a raw [`SigningKey`].
///
/// Synchronous signing wrapped in [`F::ready`](FutureForm::ready).
#[future_form(Sendable, Local)]
impl<F: FutureForm> AsyncSigner<F> for SigningKey {
    type Ephemeral = SigningKey;

    fn generate_ephemeral<R: rand::CryptoRng + ?Sized>(
        &self,
        csprng: &mut R,
    ) -> F::Future<'_, Result<SigningKey, SigningError>> {
        F::ready(Ok(crate::signer::generate_signing_key(csprng)))
    }

    fn try_sign_bytes_async<'a>(
        &'a self,
        payload_bytes: &'a [u8],
    ) -> F::Future<'a, Result<Signature, SigningError>> {
        F::ready(self.try_sign_bytes_sync_basic(payload_bytes))
    }
}

/// Low-level variant of the (now-removed) `SyncSigner`.
///
/// This is less constrained and lower-level. It is used by
/// [`EphemeralSigner`](crate::signer::ephemeral::EphemeralSigner)
/// which takes a `Box<dyn SyncSignerBasic>`.
pub trait SyncSignerBasic {
    /// Sign a byte slice synchronously.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rand::{rand_core::UnwrapErr, rngs::SysRng};
    /// # use keyhive_crypto::signer::{memory::MemorySigner, sync_signer::SyncSignerBasic};
    /// #
    /// let signer = MemorySigner::generate(&mut UnwrapErr(SysRng));
    /// let sig = signer.try_sign_bytes_sync_basic(b"hello world");
    /// assert!(sig.is_ok());
    /// ```
    fn try_sign_bytes_sync_basic(&self, payload_bytes: &[u8]) -> Result<Signature, SigningError>;
}

/// The composite signature (RFC 10073), deterministic in both halves: one key
/// signing one message always gives the same signature.
impl SyncSignerBasic for SigningKey {
    #[instrument(skip_all)]
    fn try_sign_bytes_sync_basic(&self, payload_bytes: &[u8]) -> Result<Signature, SigningError> {
        self.sign(payload_bytes)
    }
}
