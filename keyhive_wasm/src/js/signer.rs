//! The JS `Signer`: ML-DSA-44, held in memory or with its seed wrapped under
//! a non-extractable WebCrypto key.

#[cfg(feature = "web-sys")]
pub mod wrapped;

use super::{signed_bytes::JsSignedBytes, signing_error::JsSigningError};
use future_form::Local;
use futures::future::LocalBoxFuture;
use keyhive_crypto::{
    bytes::Bytes,
    identifier::Identifier,
    signature::Signature,
    signer::{async_signer::AsyncSigner, SigningError, SigningKey},
    verifiable::Verifiable,
    verified::Verified,
};
use thiserror::Error;
use wasm_bindgen::prelude::*;

#[derive(Debug, Clone)]
#[wasm_bindgen(js_name = Signer)]
pub struct JsSigner(pub(crate) JsSignerOptions);

#[wasm_bindgen(js_class = Signer)]
impl JsSigner {
    /// A fresh signer: wrapped ([`JsSigner::generate_wrapped`]) where
    /// WebCrypto is available, otherwise in memory.
    #[cfg(feature = "web-sys")]
    #[wasm_bindgen]
    pub async fn generate() -> Self {
        Self::generate_wrapped()
            .await
            .unwrap_or_else(|_| Self::generate_memory())
    }

    /// A fresh in-memory signer.
    #[cfg(not(feature = "web-sys"))]
    #[wasm_bindgen]
    pub async fn generate() -> Self {
        Self::generate_memory()
    }

    /// A fresh signer whose seed is encrypted under a new non-extractable
    /// WebCrypto AES-256-GCM key, and decrypted only while it signs.
    ///
    /// WebCrypto has no ML-DSA: signing happens in Wasm. Store
    /// [`JsSigner::wrapped_parts`] (the key survives IndexedDB) and load them
    /// with [`JsSigner::from_wrapped`].
    #[cfg(feature = "web-sys")]
    #[wasm_bindgen(js_name = generateWrapped)]
    pub async fn generate_wrapped() -> Result<Self, JsWrappedSignerError> {
        Ok(JsSigner(JsSignerOptions::Wrapped(
            wrapped::Wrapped::generate().await?,
        )))
    }

    /// Load a wrapped signer from its stored parts. Fails if the seed does
    /// not decrypt under the key.
    #[cfg(feature = "web-sys")]
    #[wasm_bindgen(js_name = fromWrapped)]
    pub async fn from_wrapped(
        wrapping_key: web_sys::CryptoKey,
        wrapped_seed: Box<[u8]>,
    ) -> Result<Self, JsWrappedSignerError> {
        Ok(JsSigner(JsSignerOptions::Wrapped(
            wrapped::Wrapped::load(wrapping_key, wrapped_seed).await?,
        )))
    }

    /// The parts to store for a wrapped signer; `undefined` for an
    /// in-memory one.
    #[cfg(feature = "web-sys")]
    #[wasm_bindgen(js_name = wrappedParts)]
    pub fn wrapped_parts(&self) -> Option<JsWrappedSignerParts> {
        match &self.0 {
            JsSignerOptions::Wrapped(wrapped) => Some(JsWrappedSignerParts {
                wrapping_key: wrapped.wrapping_key().clone(),
                wrapped_seed: wrapped.wrapped_seed().into(),
            }),
            JsSignerOptions::Memory(_) => None,
        }
    }

    #[wasm_bindgen(js_name = generateMemory)]
    pub fn generate_memory() -> Self {
        JsSigner(JsSignerOptions::Memory(
            keyhive_crypto::signer::generate_signing_key(&mut rand::rng()),
        ))
    }

    /// The in-memory signer for a 32-byte ML-DSA-44 seed (FIPS 204
    /// `ML-DSA.KeyGen_internal`): the same seed always gives the same key.
    #[wasm_bindgen(js_name = memorySignerFromBytes)]
    pub fn memory_signer_from_bytes(bytes: &[u8]) -> Result<Self, CannotParseSigningKey> {
        // Borrowed, not copied into a Vec or an array: neither copy would be
        // wiped, and `from_seed` takes a reference.
        let seed = <&[u8; 32]>::try_from(bytes).map_err(|_| CannotParseSigningKey)?;
        Ok(JsSigner(JsSignerOptions::Memory(SigningKey::from_seed(
            seed.into(),
        ))))
    }

    #[wasm_bindgen(getter, js_name = variant)]
    pub fn variant(&self) -> String {
        match &self.0 {
            JsSignerOptions::Memory(_) => "MEMORY".to_string(),

            #[cfg(feature = "web-sys")]
            JsSignerOptions::Wrapped(_) => "WRAPPED".to_string(),
        }
    }

    /// Sign bytes with this key. They verify as nothing else the key signs:
    /// not as a certificate, a prekey operation or a CGKA operation.
    #[wasm_bindgen(js_name = trySign)]
    pub async fn try_sign(&self, bytes: &[u8]) -> Result<JsSignedBytes, JsSigningError> {
        let verified = Verified::sign::<Local, _>(&Bytes::from(bytes), self).await?;
        Ok(JsSignedBytes(verified.signed().clone()))
    }

    /// The encoded ML-DSA-44 verifying key (1312 bytes).
    #[wasm_bindgen(getter, js_name = verifyingKey)]
    pub fn verifying_key(&self) -> Box<[u8]> {
        self.0.verifying_key().as_bytes().as_slice().into()
    }

    #[wasm_bindgen(js_name = clone)]
    pub fn js_clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl Verifiable for JsSigner {
    fn verifying_key(&self) -> Identifier {
        self.0.verifying_key()
    }
}

impl AsyncSigner<Local> for JsSigner {
    fn try_sign_bytes_async<'a>(
        &'a self,
        payload_bytes: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<Signature, SigningError>> {
        self.0.try_sign_bytes_async(payload_bytes)
    }
}

#[derive(Debug, Clone)]
pub enum JsSignerOptions {
    Memory(SigningKey),

    #[cfg(feature = "web-sys")]
    Wrapped(wrapped::Wrapped),
}

impl Verifiable for JsSignerOptions {
    fn verifying_key(&self) -> Identifier {
        match self {
            JsSignerOptions::Memory(key) => Identifier::from(key),

            #[cfg(feature = "web-sys")]
            JsSignerOptions::Wrapped(wrapped) => wrapped.verifying_key(),
        }
    }
}

impl AsyncSigner<Local> for JsSignerOptions {
    fn try_sign_bytes_async<'a>(
        &'a self,
        payload_bytes: &'a [u8],
    ) -> LocalBoxFuture<'a, Result<Signature, SigningError>> {
        Box::pin(async move {
            match self {
                JsSignerOptions::Memory(key) => {
                    AsyncSigner::<Local>::try_sign_bytes_async(key, payload_bytes).await
                }

                #[cfg(feature = "web-sys")]
                JsSignerOptions::Wrapped(wrapped) => wrapped.sign(payload_bytes).await,
            }
        })
    }
}

#[wasm_bindgen]
#[derive(Debug, Clone, Copy, Error)]
#[error("Cannot parse ML-DSA-44 signing key seed")]
pub struct CannotParseSigningKey;

/// A wrapped signer's stored form: the non-extractable key and the encrypted
/// seed. Keep both; neither alone signs.
#[cfg(feature = "web-sys")]
#[wasm_bindgen(js_name = WrappedSignerParts)]
#[derive(Debug, Clone)]
pub struct JsWrappedSignerParts {
    wrapping_key: web_sys::CryptoKey,
    wrapped_seed: Box<[u8]>,
}

#[cfg(feature = "web-sys")]
#[wasm_bindgen(js_class = WrappedSignerParts)]
impl JsWrappedSignerParts {
    /// The non-extractable AES-256-GCM key.
    #[wasm_bindgen(getter, js_name = wrappingKey)]
    pub fn wrapping_key(&self) -> web_sys::CryptoKey {
        self.wrapping_key.clone()
    }

    /// The nonce followed by the encrypted seed.
    #[wasm_bindgen(getter, js_name = wrappedSeed)]
    pub fn wrapped_seed(&self) -> Box<[u8]> {
        self.wrapped_seed.clone()
    }
}

/// Why a wrapped signer could not be made or loaded.
#[cfg(feature = "web-sys")]
#[wasm_bindgen(js_name = WrappedSignerError)]
#[derive(Debug, Clone, Error)]
#[error(transparent)]
pub struct JsWrappedSignerError(#[from] wrapped::WrappedSignerError);

#[cfg(feature = "web-sys")]
#[wasm_bindgen(js_class = WrappedSignerError)]
impl JsWrappedSignerError {
    pub fn message(&self) -> String {
        self.0.to_string()
    }
}

#[cfg(all(test, feature = "web-sys"))]
mod tests {
    use super::*;
    use wasm_bindgen_test::*;

    #[cfg(feature = "browser_test")]
    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    async fn sign(signer: &JsSigner, bytes: &[u8]) -> Verified<Bytes> {
        Verified::sign::<Local, _>(&Bytes::from(bytes), signer)
            .await
            .expect("a signer signs")
    }

    async fn wrapped() -> JsSigner {
        JsSigner::generate_wrapped()
            .await
            .expect("WebCrypto is available")
    }

    #[wasm_bindgen_test]
    async fn generate_prefers_the_wrapped_signer() {
        assert_eq!(JsSigner::generate().await.variant(), "WRAPPED");
    }

    #[wasm_bindgen_test]
    async fn a_wrapped_signer_signs_as_its_verifying_key() {
        let signer = wrapped().await;
        let verified = sign(&signer, b"hello").await;
        assert_eq!(verified.issuer(), Verifiable::verifying_key(&signer));
        assert_eq!(
            &*signer.verifying_key(),
            verified.issuer().as_bytes().as_slice()
        );
    }

    #[wasm_bindgen_test]
    async fn stored_parts_load_the_same_signer() {
        let signer = wrapped().await;
        let parts = signer.wrapped_parts().expect("a wrapped signer has parts");
        let loaded = JsSigner::from_wrapped(parts.wrapping_key(), parts.wrapped_seed())
            .await
            .expect("its own parts load");
        assert_eq!(
            Verifiable::verifying_key(&loaded),
            Verifiable::verifying_key(&signer)
        );
        // Deterministic ML-DSA: the same key signs the same bytes the same way.
        assert_eq!(sign(&loaded, b"m").await, sign(&signer, b"m").await);
    }

    #[wasm_bindgen_test]
    async fn a_seed_does_not_load_under_another_key() {
        let mine = wrapped().await.wrapped_parts().expect("wrapped");
        let theirs = wrapped().await.wrapped_parts().expect("wrapped");
        assert!(
            JsSigner::from_wrapped(theirs.wrapping_key(), mine.wrapped_seed())
                .await
                .is_err()
        );
    }

    #[wasm_bindgen_test]
    async fn a_tampered_or_short_seed_does_not_load() {
        let parts = wrapped().await.wrapped_parts().expect("wrapped");
        let mut tampered = parts.wrapped_seed();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(JsSigner::from_wrapped(parts.wrapping_key(), tampered)
            .await
            .is_err());
        assert!(
            JsSigner::from_wrapped(parts.wrapping_key(), Box::new([0u8; 5]))
                .await
                .is_err()
        );
    }

    #[wasm_bindgen_test]
    async fn an_in_memory_signer_has_no_wrapped_parts() {
        let signer = JsSigner::generate_memory();
        assert_eq!(signer.variant(), "MEMORY");
        assert!(signer.wrapped_parts().is_none());
    }
}
