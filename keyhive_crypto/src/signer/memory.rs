//! In-memory signer.

use super::sync_signer::SyncSignerBasic;
use crate::{
    signature::Signature,
    signer::{async_signer::AsyncSigner, SigningError, SigningKey},
    verifiable::Verifiable,
    verifying_key::VerifyingKey,
};
use core::hash::Hash;
#[cfg(feature = "std")]
use dupe::Dupe;
use future_form::{future_form, FutureForm, Local, Sendable};
use tracing::instrument;
use zeroize::Zeroizing;

/// An in-memory signer.
///
/// This signer is backed by an in-memory composite ML-DSA-65 / ECDSA P-384
/// signing key, made from a 32-byte seed and wiped on drop.
///
/// <div class="warning">
///
/// While very convenient, an in-memory signing key can be leaked.
/// It is recommended to use a non-extractable key (and thus [`AsyncSigner`])
/// instead.
///
/// </div>
///
/// [`AsyncSigner`]: crate::signer::async_signer::AsyncSigner
#[derive(Debug, Clone)]
pub struct MemorySigner(
    /// The underlying signing key.
    pub SigningKey,
);

impl MemorySigner {
    /// Randomly generates a new in-memory signer.
    ///
    /// # Arguments
    ///
    /// * `csprng` - A cryptographically secure random number generator.
    ///
    /// # Examples
    ///
    /// ```
    /// # use rand::{rand_core::UnwrapErr, rngs::SysRng};
    /// # use keyhive_crypto::{
    /// #    verifying_key::VerifyingKey,
    /// #    signer::memory::MemorySigner,
    /// #    verifiable::Verifiable
    /// # };
    /// let signer = MemorySigner::generate(&mut UnwrapErr(SysRng));
    /// assert_eq!(signer.seed().len(), 32);
    /// assert_eq!(signer.verifying_key().as_bytes().len(), VerifyingKey::LEN);
    /// ```
    pub fn generate<R: rand::CryptoRng>(csprng: &mut R) -> Self {
        Self(super::generate_signing_key(csprng))
    }

    /// The signer for a 32-byte seed. The same seed always gives the same
    /// key.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_seed(seed))
    }

    /// The 32-byte seed this key was made from: the form to store it in.
    ///
    /// <div class="warning">
    ///
    /// This is the signing key. Keep it secret and wipe copies of it.
    ///
    /// </div>
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(self.0.seed());
        seed
    }

    /// Sign a byte slice synchronously.
    ///
    /// Convenience method for tests and contexts where async is
    /// unnecessary. The same operation is available via
    /// [`AsyncSigner::try_sign_bytes_async`] (which wraps this with
    /// [`FutureForm::ready`]).
    pub fn try_sign_bytes_sync(&self, payload_bytes: &[u8]) -> Result<Signature, SigningError> {
        self.0.try_sign_bytes_sync_basic(payload_bytes)
    }
}

#[future_form(Sendable, Local)]
impl<F: FutureForm> AsyncSigner<F> for MemorySigner {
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
        F::ready(self.try_sign_bytes_sync(payload_bytes))
    }
}

impl SyncSignerBasic for MemorySigner {
    #[instrument(skip_all)]
    fn try_sign_bytes_sync_basic(&self, payload_bytes: &[u8]) -> Result<Signature, SigningError> {
        self.try_sign_bytes_sync(payload_bytes)
    }
}

impl Hash for MemorySigner {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.verifying_key().hash(state);
    }
}

#[cfg(feature = "std")]
impl Dupe for MemorySigner {
    fn dupe(&self) -> Self {
        Self(self.0.clone())
    }
}

impl PartialEq for MemorySigner {
    fn eq(&self, other: &Self) -> bool {
        self.verifying_key() == other.verifying_key()
    }
}

impl Eq for MemorySigner {}

impl From<SigningKey> for MemorySigner {
    fn from(key: SigningKey) -> Self {
        Self(key)
    }
}

impl Verifiable for MemorySigner {
    fn verifying_key(&self) -> VerifyingKey {
        self.0.verifying_key().clone()
    }
}
