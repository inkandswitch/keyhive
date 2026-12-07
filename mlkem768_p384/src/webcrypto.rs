//! Decapsulation keys held as non-extractable WebCrypto keys.
//!
//! [`WebCryptoDecapsulationKey`] keeps the ML-KEM-768 and ECDH P-384 secret
//! keys inside WebCrypto, where no script can read them. Decapsulation runs
//! `decapsulateBits` and `deriveBits` there, and the draft's combiner here:
//! WebCrypto has no hybrid of these two, and no way to combine two keys'
//! outputs without returning them as bytes. The two shared secrets therefore
//! pass through this module, which wipes its copies and the buffers WebCrypto
//! returned (best effort: the JS engine may have copied them).
//!
//! Encapsulation needs no secret, so senders use
//! [`EncapsulationKey::encapsulate`] in Wasm, and the two kinds of
//! decapsulation key accept the same ciphertexts.
//!
//! Needs a runtime whose WebCrypto has ML-KEM-768 (Chrome 155+, Node 24.7+).

use crate::{
    combine, parse_point, Ciphertext, EncapsulationKey, InvalidCiphertext, InvalidKey,
    SharedSecret, ECDH_SS_LEN, MLKEM_EK_LEN, POINT_LEN,
};
use js_sys::{Array, ArrayBuffer, Function, Object, Promise, Reflect, Uint8Array};
use std::{string::String, vec::Vec};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroizing;

const ML_KEM: &str = "ML-KEM-768";

/// A composite decapsulation key whose two secret keys are non-extractable
/// WebCrypto `CryptoKey`s.
///
/// To keep one across sessions, store [`Self::ml_kem_key`],
/// [`Self::p384_key`] (`CryptoKey`s survive structured cloning, so
/// IndexedDB holds them without exposing them) and the encapsulation key's
/// bytes, then rebuild with [`Self::from_crypto_keys`].
#[derive(Debug, Clone)]
pub struct WebCryptoDecapsulationKey {
    ml_kem: JsValue,
    p384: JsValue,
    encapsulation_key: EncapsulationKey,
}

impl WebCryptoDecapsulationKey {
    /// A fresh key pair for each half, generated inside WebCrypto with
    /// `extractable: false`.
    ///
    /// # Errors
    ///
    /// [`WebCryptoError`] if the runtime has no WebCrypto ML-KEM-768 or
    /// ECDH P-384, or refuses to generate keys.
    pub async fn generate() -> Result<Self, WebCryptoError> {
        let subtle = subtle()?;

        let ml_kem = call(
            &subtle,
            "generateKey",
            &[
                algorithm(ML_KEM, &[]),
                false.into(),
                usages(&["encapsulateBits", "decapsulateBits"]),
            ],
        )
        .await?;
        let ml_kem_public = bytes(
            &call(
                &subtle,
                "exportKey",
                &["raw-public".into(), get(&ml_kem, "publicKey")?],
            )
            .await?,
        )?;

        let p384 = call(
            &subtle,
            "generateKey",
            &[ecdh_algorithm(), false.into(), usages(&["deriveBits"])],
        )
        .await?;
        let p384_public = bytes(
            &call(
                &subtle,
                "exportKey",
                &["raw".into(), get(&p384, "publicKey")?],
            )
            .await?,
        )?;

        let mut encoded = [0u8; EncapsulationKey::LEN];
        if ml_kem_public.len() != MLKEM_EK_LEN || p384_public.len() != POINT_LEN {
            return Err(WebCryptoError::Unexpected);
        }
        encoded[..MLKEM_EK_LEN].copy_from_slice(&ml_kem_public);
        encoded[MLKEM_EK_LEN..].copy_from_slice(&p384_public);

        Ok(Self {
            ml_kem: get(&ml_kem, "privateKey")?,
            p384: get(&p384, "privateKey")?,
            encapsulation_key: EncapsulationKey::from_bytes(&encoded)?,
        })
    }

    /// Rebuild a key from its two stored private `CryptoKey`s and its
    /// encapsulation key.
    ///
    /// # Errors
    ///
    /// [`WebCryptoError::Extractable`] if either key is extractable, and
    /// [`WebCryptoError::WrongAlgorithm`] if either is not a private key of
    /// its half's algorithm. That the keys belong to `encapsulation_key` is
    /// not checked: a mismatch decapsulates to secrets that open nothing.
    pub fn from_crypto_keys(
        ml_kem: JsValue,
        p384: JsValue,
        encapsulation_key: EncapsulationKey,
    ) -> Result<Self, WebCryptoError> {
        for key in [&ml_kem, &p384] {
            if get(key, "extractable")?.as_bool() != Some(false) {
                return Err(WebCryptoError::Extractable);
            }

            if get(key, "type")?.as_string().as_deref() != Some("private") {
                return Err(WebCryptoError::WrongAlgorithm);
            }
        }

        let name = |key: &JsValue| -> Result<Option<String>, WebCryptoError> {
            Ok(get(&get(key, "algorithm")?, "name")?.as_string())
        };
        if name(&ml_kem)?.as_deref() != Some(ML_KEM) || name(&p384)?.as_deref() != Some("ECDH") {
            return Err(WebCryptoError::WrongAlgorithm);
        }

        Ok(Self {
            ml_kem,
            p384,
            encapsulation_key,
        })
    }

    /// The key senders encapsulate to.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.encapsulation_key
    }

    /// The ML-KEM-768 private `CryptoKey`, for storage.
    pub fn ml_kem_key(&self) -> &JsValue {
        &self.ml_kem
    }

    /// The ECDH P-384 private `CryptoKey`, for storage.
    pub fn p384_key(&self) -> &JsValue {
        &self.p384
    }

    /// Recover the shared secret from a ciphertext made for this key.
    ///
    /// # Errors
    ///
    /// [`WebCryptoError::InvalidCiphertext`] if the P-384 half is not an
    /// uncompressed point on the curve, and other [`WebCryptoError`]s if
    /// WebCrypto refuses.
    pub async fn decapsulate(
        &self,
        ciphertext: &Ciphertext,
    ) -> Result<SharedSecret, WebCryptoError> {
        parse_point(ciphertext.p384_bytes()).ok_or(InvalidCiphertext)?;
        let subtle = subtle()?;

        let ml_kem_ss = secret_bytes::<32>(
            &call(
                &subtle,
                "decapsulateBits",
                &[
                    algorithm(ML_KEM, &[]),
                    self.ml_kem.clone(),
                    Uint8Array::from(ciphertext.ml_kem_bytes().as_slice()).into(),
                ],
            )
            .await?,
        )?;

        let ephemeral = call(
            &subtle,
            "importKey",
            &[
                "raw".into(),
                Uint8Array::from(ciphertext.p384_bytes().as_slice()).into(),
                ecdh_algorithm(),
                true.into(),
                Array::new().into(),
            ],
        )
        .await?;
        let ecdh_ss = secret_bytes::<ECDH_SS_LEN>(
            &call(
                &subtle,
                "deriveBits",
                &[
                    algorithm("ECDH", &[("public", ephemeral)]),
                    self.p384.clone(),
                    ((ECDH_SS_LEN * 8) as u32).into(),
                ],
            )
            .await?,
        )?;

        Ok(combine(
            ml_kem_ss.as_slice(),
            ecdh_ss.as_slice(),
            ciphertext.p384_bytes(),
            self.encapsulation_key.p384_bytes(),
        ))
    }
}

/// Why a WebCrypto operation failed.
#[derive(Debug, thiserror::Error)]
pub enum WebCryptoError {
    /// The runtime has no `crypto.subtle`.
    #[error("WebCrypto is not available")]
    Unavailable,

    /// WebCrypto refused the operation, such as an unsupported algorithm.
    #[error("WebCrypto refused the operation: {0:?}")]
    Refused(JsValue),

    /// WebCrypto returned something of the wrong shape or length.
    #[error("WebCrypto returned an unexpected value")]
    Unexpected,

    /// A key to hold was extractable.
    #[error("the key is extractable")]
    Extractable,

    /// A key to hold was not a private key of the expected algorithm.
    #[error("the key is not a private key of the expected algorithm")]
    WrongAlgorithm,

    /// The public keys WebCrypto produced do not form a valid key.
    #[error(transparent)]
    InvalidKey(#[from] InvalidKey),

    /// The ciphertext's P-384 half is not a point on the curve.
    #[error(transparent)]
    InvalidCiphertext(#[from] InvalidCiphertext),
}

fn subtle() -> Result<JsValue, WebCryptoError> {
    let crypto = Reflect::get(&js_sys::global(), &"crypto".into())
        .map_err(|_| WebCryptoError::Unavailable)?;
    let subtle =
        Reflect::get(&crypto, &"subtle".into()).map_err(|_| WebCryptoError::Unavailable)?;
    if subtle.is_undefined() {
        return Err(WebCryptoError::Unavailable);
    }

    Ok(subtle)
}

/// Call `target[method](...args)` and await the promise it returns.
async fn call(target: &JsValue, method: &str, args: &[JsValue]) -> Result<JsValue, WebCryptoError> {
    let function: Function = get(target, method)?
        .dyn_into()
        .map_err(|_| WebCryptoError::Unavailable)?;
    let promise: Promise = function
        .apply(target, &args.iter().collect::<Array>())
        .map_err(WebCryptoError::Refused)?
        .dyn_into()
        .map_err(|_| WebCryptoError::Unexpected)?;
    JsFuture::from(promise)
        .await
        .map_err(WebCryptoError::Refused)
}

fn get(target: &JsValue, key: &str) -> Result<JsValue, WebCryptoError> {
    Reflect::get(target, &key.into()).map_err(|_| WebCryptoError::Unexpected)
}

fn algorithm(name: &str, fields: &[(&str, JsValue)]) -> JsValue {
    let object = Object::new();
    let set = |key: &str, value: &JsValue| {
        Reflect::set(&object, &key.into(), value).expect("setting a field of a fresh object");
    };
    set("name", &name.into());
    fields.iter().for_each(|(key, value)| set(key, value));
    object.into()
}

fn ecdh_algorithm() -> JsValue {
    algorithm("ECDH", &[("namedCurve", "P-384".into())])
}

fn usages(usages: &[&str]) -> JsValue {
    usages
        .iter()
        .map(|u| JsValue::from(*u))
        .collect::<Array>()
        .into()
}

/// A public value's bytes.
fn bytes(buffer: &JsValue) -> Result<Vec<u8>, WebCryptoError> {
    let buffer: &ArrayBuffer = buffer.dyn_ref().ok_or(WebCryptoError::Unexpected)?;
    Ok(Uint8Array::new(buffer).to_vec())
}

/// A secret's bytes, copied into a wiped array; the `ArrayBuffer` WebCrypto
/// returned is zeroed too.
fn secret_bytes<const N: usize>(buffer: &JsValue) -> Result<Zeroizing<[u8; N]>, WebCryptoError> {
    let buffer: &ArrayBuffer = buffer.dyn_ref().ok_or(WebCryptoError::Unexpected)?;
    let view = Uint8Array::new(buffer);
    let mut out = Zeroizing::new([0u8; N]);
    let fits = view.length() as usize == N;
    if fits {
        view.copy_to(out.as_mut_slice());
    }

    view.fill(0, 0, view.length());
    fits.then_some(out).ok_or(WebCryptoError::Unexpected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DecapsulationKey;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    async fn a_rust_encapsulation_decapsulates_in_webcrypto() {
        let key = WebCryptoDecapsulationKey::generate()
            .await
            .expect("WebCrypto has ML-KEM-768");
        let (ct, ss) = key.encapsulation_key().encapsulate(&mut rand::rng());
        assert_eq!(key.decapsulate(&ct).await.expect("a fresh ciphertext"), ss);

        let other = DecapsulationKey::generate(&mut rand::rng());
        let (ct, ss) = other.encapsulation_key().encapsulate(&mut rand::rng());
        assert_ne!(
            key.decapsulate(&ct)
                .await
                .expect("a well-formed ciphertext"),
            ss
        );
    }

    #[wasm_bindgen_test]
    async fn the_private_keys_cannot_be_exported() {
        let key = WebCryptoDecapsulationKey::generate()
            .await
            .expect("WebCrypto has ML-KEM-768");
        let subtle = subtle().expect("WebCrypto");
        for (format, private) in [("raw-seed", key.ml_kem_key()), ("pkcs8", key.p384_key())] {
            assert!(
                call(&subtle, "exportKey", &[format.into(), private.clone()])
                    .await
                    .is_err()
            );
        }
    }

    #[wasm_bindgen_test]
    async fn stored_keys_rebuild_the_same_key() {
        let key = WebCryptoDecapsulationKey::generate()
            .await
            .expect("WebCrypto has ML-KEM-768");
        let rebuilt = WebCryptoDecapsulationKey::from_crypto_keys(
            key.ml_kem_key().clone(),
            key.p384_key().clone(),
            key.encapsulation_key().clone(),
        )
        .expect("non-extractable private keys");
        let (ct, ss) = key.encapsulation_key().encapsulate(&mut rand::rng());
        assert_eq!(
            rebuilt.decapsulate(&ct).await.expect("a fresh ciphertext"),
            ss
        );
    }

    #[wasm_bindgen_test]
    async fn an_extractable_or_swapped_key_is_refused() {
        let key = WebCryptoDecapsulationKey::generate()
            .await
            .expect("WebCrypto has ML-KEM-768");
        let subtle = subtle().expect("WebCrypto");
        let extractable = call(
            &subtle,
            "generateKey",
            &[ecdh_algorithm(), true.into(), usages(&["deriveBits"])],
        )
        .await
        .expect("an ECDH key");
        let extractable = get(&extractable, "privateKey").expect("a private key");
        assert!(matches!(
            WebCryptoDecapsulationKey::from_crypto_keys(
                key.ml_kem_key().clone(),
                extractable,
                key.encapsulation_key().clone(),
            ),
            Err(WebCryptoError::Extractable)
        ));
        assert!(matches!(
            WebCryptoDecapsulationKey::from_crypto_keys(
                key.p384_key().clone(),
                key.ml_kem_key().clone(),
                key.encapsulation_key().clone(),
            ),
            Err(WebCryptoError::WrongAlgorithm)
        ));
    }

    #[wasm_bindgen_test]
    async fn a_point_off_the_curve_is_refused() {
        let key = WebCryptoDecapsulationKey::generate()
            .await
            .expect("WebCrypto has ML-KEM-768");
        let (ct, _) = key.encapsulation_key().encapsulate(&mut rand::rng());
        let mut bytes = *ct.as_bytes();
        bytes[Ciphertext::LEN - 1] ^= 1;
        assert!(matches!(
            key.decapsulate(&Ciphertext::from_bytes(bytes)).await,
            Err(WebCryptoError::InvalidCiphertext(_))
        ));
    }
}
