//! Async [ML-DSA] signer trait.
//!
//! [ML-DSA]: https://csrc.nist.gov/pubs/fips/204/final

use crate::{signature::Signature, signer::SigningError, verifiable::Verifiable};
use future_form::FutureForm;

/// Async [ML-DSA] signer trait.
///
/// This is the primary signer interface for keyhive. All signing
/// operations go through this trait, regardless of whether the
/// underlying implementation is synchronous (in-memory key) or
/// genuinely asynchronous (WebCrypto, KMS).
///
/// The `F: FutureForm` parameter determines whether the returned
/// futures are `Send` (for multi-threaded runtimes) or `!Send`
/// (for Wasm / single-threaded executors). Use
/// [`Sendable`](future_form::Sendable) for the former and
/// [`Local`](future_form::Local) for the latter.
///
/// Synchronous signers (like [`MemorySigner`]) implement this for
/// _both_ `Sendable` and `Local` using [`F::ready`](FutureForm::ready), so they work
/// in any context.
///
/// [ML-DSA]: https://csrc.nist.gov/pubs/fips/204/final
/// [`MemorySigner`]: crate::signer::memory::MemorySigner
pub trait AsyncSigner<F: FutureForm>: Verifiable {
    /// What [`Self::generate_ephemeral`] makes.
    type Ephemeral: AsyncSigner<F>;

    /// Sign a byte slice asynchronously.
    fn try_sign_bytes_async<'a>(
        &'a self,
        payload_bytes: &'a [u8],
    ) -> F::Future<'a, Result<Signature, SigningError>>;

    /// A fresh key for a new document or group: it signs the subject's root
    /// edges, its verifying key becomes the subject's identifier, and it is
    /// then dropped. It must be held as safely as this signer's own key: a
    /// leaked root key can admit anyone to its subject, for good. A signer
    /// whose key is a non-extractable WebCrypto key makes another one; an
    /// in-memory signer makes an in-memory key from `csprng`
    /// ([`generate_signing_key`](crate::signer::generate_signing_key)).
    fn generate_ephemeral<R: rand::CryptoRng + ?Sized>(
        &self,
        csprng: &mut R,
    ) -> F::Future<'_, Result<Self::Ephemeral, SigningError>>;
}
