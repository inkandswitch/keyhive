//! A composite ML-DSA-65 / ECDSA P-384 signer whose 32-byte seed is kept
//! encrypted under a non-extractable WebCrypto AES-256-GCM key, and decrypted
//! only for the length of one signature.
//!
//! The fallback where WebCrypto has no ML-DSA-65 (see
//! [`webcrypto`](super::webcrypto) for the signer that keeps both keys in
//! WebCrypto): signing happens here in Wasm. What WebCrypto adds is that the
//! seed at rest is ciphertext under a key no script can read: a dump of the
//! app's storage yields neither the seed nor the key. Code running in the page
//! can still ask WebCrypto to decrypt the seed, so this protects storage and
//! shortens the time the seed spends in memory; it does not protect against a
//! compromised origin.
//!
//! Each signature decrypts the seed, copies it into Wasm memory and
//! overwrites the JavaScript buffer in one synchronous step, signs, and wipes
//! the seed and the expanded keys on drop. The JavaScript side is best effort:
//! WebCrypto's own buffers, and copies the engine made, are out of reach.

use js_sys::{ArrayBuffer, Reflect, Uint8Array};
use keyhive_crypto::{
    signature::Signature,
    signer::{memory::MemorySigner, SigningError},
    verifiable::Verifiable,
    verifying_key::VerifyingKey,
};
use thiserror::Error;
use wasm_bindgen::{prelude::*, JsCast};
use wasm_bindgen_futures::JsFuture;
use web_sys::{AesGcmParams, AesKeyGenParams, CryptoKey, SubtleCrypto};
use zeroize::Zeroizing;

/// A signing seed's length; it expands to both halves of the composite key.
const SEED_LEN: usize = 32;

/// An AES-GCM nonce's length, the 96 bits WebCrypto recommends.
const NONCE_LEN: usize = 12;

/// The wrapping key, the wrapped seed, and the verifying key they produce.
#[derive(Debug, Clone)]
pub struct Wrapped {
    wrapping_key: CryptoKey,

    /// `nonce ‖ AES-256-GCM(wrapping_key, nonce, seed)`.
    wrapped_seed: Box<[u8]>,

    /// Computed when the signer is made or loaded, so reading it needs no
    /// decryption.
    verifying_key: VerifyingKey,
}

impl Wrapped {
    /// A fresh seed under a fresh non-extractable wrapping key.
    pub async fn generate() -> Result<Self, WrappedSignerError> {
        let subtle = subtle()?;
        let usages = js_sys::Array::of2(&"encrypt".into(), &"decrypt".into());
        let wrapping_key: CryptoKey = JsFuture::from(subtle.generate_key_with_object(
            &AesKeyGenParams::new("AES-GCM", 256),
            false,
            &usages,
        )?)
        .await?
        .dyn_into()?;

        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        fill(&mut rand::rng(), seed.as_mut_slice());
        let verifying_key = MemorySigner::from_seed(&seed).verifying_key();

        // Random, and used once: each wrapping key encrypts one seed.
        let nonce: [u8; NONCE_LEN] = rand::random();
        // WebCrypto copies the plaintext when `encrypt` is called, so the
        // seed can be wiped before the promise settles.
        let promise = subtle.encrypt_with_object_and_u8_array(
            &gcm(&nonce),
            &wrapping_key,
            seed.as_slice(),
        )?;
        drop(seed);
        let ciphertext = Uint8Array::new(&JsFuture::from(promise).await?);

        let mut wrapped_seed = Vec::with_capacity(NONCE_LEN + ciphertext.length() as usize);
        wrapped_seed.extend_from_slice(&nonce);
        wrapped_seed.extend(ciphertext.to_vec());
        Ok(Wrapped {
            wrapping_key,
            wrapped_seed: wrapped_seed.into_boxed_slice(),
            verifying_key,
        })
    }

    /// Load a signer an app stored. Decrypts the seed once, to compute the
    /// verifying key and to check that the parts belong together.
    pub async fn load(
        wrapping_key: CryptoKey,
        wrapped_seed: Box<[u8]>,
    ) -> Result<Self, WrappedSignerError> {
        let seed = decrypt_seed(&wrapping_key, &wrapped_seed).await?;
        let verifying_key = MemorySigner::from_seed(&seed).verifying_key();
        Ok(Wrapped {
            wrapping_key,
            wrapped_seed,
            verifying_key,
        })
    }

    /// The non-extractable key the seed is encrypted under.
    pub fn wrapping_key(&self) -> &CryptoKey {
        &self.wrapping_key
    }

    /// `nonce ‖ ciphertext`: what to store beside the wrapping key.
    pub fn wrapped_seed(&self) -> &[u8] {
        &self.wrapped_seed
    }

    /// Decrypt the seed, sign, and wipe the seed and the expanded key.
    pub async fn sign(&self, payload: &[u8]) -> Result<Signature, SigningError> {
        let seed = decrypt_seed(&self.wrapping_key, &self.wrapped_seed)
            .await
            .map_err(|_| SigningError::Unavailable)?;
        MemorySigner::from_seed(&seed).try_sign_bytes_sync(payload)
    }
}

impl Verifiable for Wrapped {
    fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key.clone()
    }
}

/// Why a wrapped signer could not be made or loaded.
#[derive(Debug, Clone, Error)]
pub enum WrappedSignerError {
    /// `globalThis.crypto` is missing or is not a `Crypto`.
    #[error("WebCrypto is not available")]
    NoWebCrypto,

    /// A WebCrypto call failed, such as a decryption under the wrong key.
    #[error("WebCrypto failed: {0:?}")]
    WebCrypto(JsValue),

    /// The wrapped seed is too short, or decrypts to something other than a
    /// seed.
    #[error("the wrapped seed is malformed")]
    Malformed,
}

impl From<JsValue> for WrappedSignerError {
    fn from(err: JsValue) -> Self {
        WrappedSignerError::WebCrypto(err)
    }
}

/// Decrypt `nonce ‖ ciphertext` under `key` and take the seed out of the
/// JavaScript buffer WebCrypto returns.
async fn decrypt_seed(
    key: &CryptoKey,
    wrapped_seed: &[u8],
) -> Result<Zeroizing<[u8; SEED_LEN]>, WrappedSignerError> {
    let (nonce, ciphertext) = wrapped_seed
        .split_at_checked(NONCE_LEN)
        .ok_or(WrappedSignerError::Malformed)?;
    let promise = subtle()?.decrypt_with_object_and_u8_array(&gcm(nonce), key, ciphertext)?;
    let plaintext: ArrayBuffer = JsFuture::from(promise).await?.dyn_into()?;
    take_seed(&plaintext)
}

/// Copy the seed into Wasm memory and overwrite the JavaScript buffer.
/// Synchronous, so no other task sees the buffer between the copy and the
/// wipe. The buffer is wiped whether or not it holds a seed.
fn take_seed(plaintext: &ArrayBuffer) -> Result<Zeroizing<[u8; SEED_LEN]>, WrappedSignerError> {
    let view = Uint8Array::new(plaintext);
    let len = view.length();
    let seed = (len as usize == SEED_LEN).then(|| {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        view.copy_to(seed.as_mut_slice());
        seed
    });
    view.fill(0, 0, len);
    seed.ok_or(WrappedSignerError::Malformed)
}

/// AES-GCM parameters for `nonce`, with the default 128-bit tag.
fn gcm(nonce: &[u8]) -> AesGcmParams {
    AesGcmParams::new("AES-GCM", &Uint8Array::from(nonce))
}

/// `globalThis.crypto.subtle`, in a window, a worker or Node. Looked up by
/// property rather than by class, since not every runtime exposes the
/// `Crypto` and `SubtleCrypto` constructors.
fn subtle() -> Result<SubtleCrypto, WrappedSignerError> {
    Reflect::get(&js_sys::global(), &"crypto".into())
        .and_then(|crypto| Reflect::get(&crypto, &"subtle".into()))
        .ok()
        .filter(|subtle| subtle.is_object())
        .map(JsCast::unchecked_into)
        .ok_or(WrappedSignerError::NoWebCrypto)
}

fn fill<R: rand::CryptoRng>(rng: &mut R, bytes: &mut [u8]) {
    rng.fill_bytes(bytes);
}
