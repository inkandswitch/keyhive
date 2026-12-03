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
    /// A fresh in-memory ML-DSA-44 signer.
    ///
    /// WebCrypto has no ML-DSA, so there is no non-extractable variant yet.
    #[wasm_bindgen]
    pub async fn generate() -> Self {
        Self::generate_memory()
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
}

impl Verifiable for JsSignerOptions {
    fn verifying_key(&self) -> Identifier {
        match self {
            JsSignerOptions::Memory(key) => Identifier::from(key),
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
            }
        })
    }
}

#[wasm_bindgen]
#[derive(Debug, Clone, Copy, Error)]
#[error("Cannot parse ML-DSA-44 signing key seed")]
pub struct CannotParseSigningKey;
