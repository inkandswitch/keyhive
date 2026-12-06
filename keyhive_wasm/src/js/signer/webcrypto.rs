//! A composite `MLDSA65-ECDSA-P384-SHA512` signer whose two signing keys are
//! non-extractable WebCrypto keys.
//!
//! WebCrypto signs each half of the composite (RFC 10073): ML-DSA-65 with
//! the composite's label as its context, and ECDSA P-384 with SHA-384, both
//! over the message representative Wasm computes. Wasm then joins the halves,
//! converting ECDSA's fixed-width `r ‖ s` to DER. No script can read either
//! key: a compromised page can ask for signatures while it runs, and cannot
//! take the keys away.
//!
//! Needs a runtime whose WebCrypto has ML-DSA-65 (Chrome 155+, Node 24.7+).

use crate::js::webcrypto::{algorithm, call, get, subtle, usages, WebCryptoError};
use js_sys::{ArrayBuffer, Uint8Array};
use keyhive_crypto::{
    signature::{message_representative, Signature, LABEL},
    signer::SigningError,
    verifiable::Verifiable,
    verifying_key::VerifyingKey,
};
use wasm_bindgen::{JsCast, JsValue};
use web_sys::CryptoKey;

const ML_DSA: &str = "ML-DSA-65";

/// The two private `CryptoKey`s and the composite verifying key they form.
#[derive(Debug, Clone)]
pub struct WebCryptoSigner {
    ml_dsa: CryptoKey,
    ecdsa: CryptoKey,
    verifying_key: VerifyingKey,
}

impl WebCryptoSigner {
    /// A fresh key pair for each half, generated inside WebCrypto with
    /// `extractable: false`.
    pub async fn generate() -> Result<Self, WebCryptoError> {
        let subtle = subtle()?;
        let ml_dsa = call(
            &subtle,
            "generateKey",
            &[
                algorithm(ML_DSA, &[]),
                false.into(),
                usages(&["sign", "verify"]),
            ],
        )
        .await?;
        let ml_dsa_public = bytes(
            &call(
                &subtle,
                "exportKey",
                &["raw-public".into(), get(&ml_dsa, "publicKey")?],
            )
            .await?,
        )?;

        let ecdsa = call(
            &subtle,
            "generateKey",
            &[ecdsa_algorithm(), false.into(), usages(&["sign", "verify"])],
        )
        .await?;
        let ecdsa_public = bytes(
            &call(
                &subtle,
                "exportKey",
                &["raw".into(), get(&ecdsa, "publicKey")?],
            )
            .await?,
        )?;

        let encoded: [u8; VerifyingKey::LEN] = [ml_dsa_public, ecdsa_public]
            .concat()
            .try_into()
            .map_err(|_| WebCryptoError::Unexpected)?;
        Ok(Self {
            ml_dsa: private_key(&ml_dsa)?,
            ecdsa: private_key(&ecdsa)?,
            verifying_key: VerifyingKey::try_from_ref(&encoded)
                .map_err(|_| WebCryptoError::Unexpected)?,
        })
    }

    /// Rebuild a signer from its two stored private keys and its verifying
    /// key. Refuses an extractable key, or one of the wrong algorithm; a key
    /// that does not match `verifying_key` makes signatures that do not
    /// verify, which [`Verified::sign`](keyhive_crypto::verified::Verified::sign)
    /// catches.
    pub fn load(
        ml_dsa: CryptoKey,
        ecdsa: CryptoKey,
        verifying_key: VerifyingKey,
    ) -> Result<Self, WebCryptoError> {
        for (key, name) in [(&ml_dsa, ML_DSA), (&ecdsa, "ECDSA")] {
            if get(key, "extractable")?.as_bool() != Some(false) {
                return Err(WebCryptoError::Extractable);
            }

            let kind = get(key, "type")?.as_string();
            let algorithm = get(&get(key, "algorithm")?, "name")?.as_string();
            if kind.as_deref() != Some("private") || algorithm.as_deref() != Some(name) {
                return Err(WebCryptoError::WrongAlgorithm);
            }
        }

        Ok(Self {
            ml_dsa,
            ecdsa,
            verifying_key,
        })
    }

    /// The ML-DSA-65 private key, for storage.
    pub fn ml_dsa_key(&self) -> &CryptoKey {
        &self.ml_dsa
    }

    /// The ECDSA P-384 private key, for storage.
    pub fn ecdsa_key(&self) -> &CryptoKey {
        &self.ecdsa
    }

    /// Sign the message representative of `payload` with both keys and join
    /// the halves.
    pub async fn sign(&self, payload: &[u8]) -> Result<Signature, SigningError> {
        self.try_sign(payload).await.map_err(|err| {
            tracing::warn!(error = %err, "WebCrypto refused to sign");
            SigningError::Unavailable
        })
    }

    async fn try_sign(&self, payload: &[u8]) -> Result<Signature, WebCryptoError> {
        let subtle = subtle()?;
        let representative = Uint8Array::from(message_representative(payload).as_slice());
        let ml_dsa = bytes(
            &call(
                &subtle,
                "sign",
                &[
                    algorithm(ML_DSA, &[("context", Uint8Array::from(LABEL).into())]),
                    self.ml_dsa.clone().into(),
                    representative.clone().into(),
                ],
            )
            .await?,
        )?;
        let ecdsa = bytes(
            &call(
                &subtle,
                "sign",
                &[
                    algorithm("ECDSA", &[("hash", "SHA-384".into())]),
                    self.ecdsa.clone().into(),
                    representative.into(),
                ],
            )
            .await?,
        )?;
        Signature::from_fixed_halves(&ml_dsa, &ecdsa).map_err(|_| WebCryptoError::Unexpected)
    }
}

impl Verifiable for WebCryptoSigner {
    fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key.clone()
    }
}

fn ecdsa_algorithm() -> JsValue {
    algorithm("ECDSA", &[("namedCurve", "P-384".into())])
}

fn private_key(pair: &JsValue) -> Result<CryptoKey, WebCryptoError> {
    get(pair, "privateKey")?
        .dyn_into()
        .map_err(|_| WebCryptoError::Unexpected)
}

fn bytes(buffer: &JsValue) -> Result<Vec<u8>, WebCryptoError> {
    let buffer: &ArrayBuffer = buffer.dyn_ref().ok_or(WebCryptoError::Unexpected)?;
    Ok(Uint8Array::new(buffer).to_vec())
}
