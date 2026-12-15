//! In-memory signer.

use super::sync_signer::SyncSignerBasic;
use crate::{
    signer::{async_signer::AsyncSigner, SigningError},
    verifiable::Verifiable,
};
use core::hash::Hash;
#[cfg(feature = "std")]
use dupe::Dupe;
use ed25519_dalek::Signer;
use future_form::{future_form, FutureForm, Local, Sendable};
use tracing::instrument;
use zeroize::Zeroizing;

/// An in-memory signer.
///
/// This signer is backed by an in-memory Ed25519 signing key.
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
    /// Raw underlying Ed25519 signing key.
    pub ed25519_dalek::SigningKey,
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
    /// #    signer::memory::MemorySigner,
    /// #    verifiable::Verifiable
    /// # };
    /// let signer = MemorySigner::generate(&mut UnwrapErr(SysRng));
    /// assert_eq!(signer.0.to_bytes().len(), 32);
    /// assert_eq!(signer.verifying_key().to_bytes().len(), 32);
    /// ```
    pub fn generate<R: rand::CryptoRng>(csprng: &mut R) -> Self {
        Self(ed25519_dalek::SigningKey::generate(csprng))
    }

    /// The signer for the Ed25519 signing key `bytes`.
    ///
    /// ```
    /// # use rand::{rand_core::UnwrapErr, rngs::SysRng};
    /// # use keyhive_crypto::signer::memory::MemorySigner;
    /// let signer = MemorySigner::generate(&mut UnwrapErr(SysRng));
    /// assert_eq!(MemorySigner::from_bytes(&signer.to_bytes()), signer);
    /// ```
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(bytes))
    }

    /// The Ed25519 signing key's bytes, wiped when dropped.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// Sign a byte slice synchronously.
    ///
    /// Convenience method for tests and contexts where async is
    /// unnecessary. The same operation is available via
    /// [`AsyncSigner::try_sign_bytes_async`] (which wraps this with
    /// [`FutureForm::ready`]).
    pub fn try_sign_bytes_sync(
        &self,
        payload_bytes: &[u8],
    ) -> Result<ed25519_dalek::Signature, SigningError> {
        self.0
            .try_sign(payload_bytes)
            .map_err(SigningError::SigningFailed)
    }
}

#[future_form(Sendable, Local)]
impl<F: FutureForm> AsyncSigner<F> for MemorySigner {
    fn try_sign_bytes_async<'a>(
        &'a self,
        payload_bytes: &'a [u8],
    ) -> F::Future<'a, Result<ed25519_dalek::Signature, SigningError>> {
        F::ready(self.try_sign_bytes_sync(payload_bytes))
    }
}

impl SyncSignerBasic for MemorySigner {
    #[instrument(skip(self))]
    fn try_sign_bytes_sync_basic(
        &self,
        payload_bytes: &[u8],
    ) -> Result<ed25519_dalek::Signature, SigningError> {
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

impl From<ed25519_dalek::SigningKey> for MemorySigner {
    fn from(key: ed25519_dalek::SigningKey) -> Self {
        Self(key)
    }
}

impl ed25519_dalek::Signer<ed25519_dalek::Signature> for MemorySigner {
    #[instrument(skip(self))]
    fn try_sign(
        &self,
        msg: &[u8],
    ) -> Result<ed25519_dalek::Signature, ed25519_dalek::SignatureError> {
        self.0.try_sign(msg)
    }
}

impl Verifiable for MemorySigner {
    fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.0.verifying_key()
    }
}
