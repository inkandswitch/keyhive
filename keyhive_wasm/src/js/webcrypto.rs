//! Calls into `globalThis.crypto.subtle` for algorithms `web-sys` has no
//! bindings for yet (ML-DSA, and parameters such as ML-DSA's `context`).

use js_sys::{Array, Function, Object, Promise, Reflect};
use thiserror::Error;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

/// Why a WebCrypto operation failed.
#[derive(Debug, Clone, Error)]
pub enum WebCryptoError {
    /// The runtime has no `crypto.subtle`, or not the method asked for.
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
}

/// `globalThis.crypto.subtle`, in a window, a worker or Node. Looked up by
/// property rather than by class, since not every runtime exposes the
/// `Crypto` and `SubtleCrypto` constructors.
pub(crate) fn subtle() -> Result<JsValue, WebCryptoError> {
    Reflect::get(&js_sys::global(), &"crypto".into())
        .and_then(|crypto| Reflect::get(&crypto, &"subtle".into()))
        .ok()
        .filter(JsValue::is_object)
        .ok_or(WebCryptoError::Unavailable)
}

/// Call `target[method](...args)` and await the promise it returns.
pub(crate) async fn call(
    target: &JsValue,
    method: &str,
    args: &[JsValue],
) -> Result<JsValue, WebCryptoError> {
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

pub(crate) fn get(target: &JsValue, key: &str) -> Result<JsValue, WebCryptoError> {
    Reflect::get(target, &key.into()).map_err(|_| WebCryptoError::Unexpected)
}

/// An algorithm object: `{ name, ...fields }`.
pub(crate) fn algorithm(name: &str, fields: &[(&str, JsValue)]) -> JsValue {
    let object = Object::new();
    let set = |key: &str, value: &JsValue| {
        Reflect::set(&object, &key.into(), value).expect("setting a field of a fresh object");
    };
    set("name", &name.into());
    fields.iter().for_each(|(key, value)| set(key, value));
    object.into()
}

pub(crate) fn usages(usages: &[&str]) -> JsValue {
    usages
        .iter()
        .map(|usage| JsValue::from(*usage))
        .collect::<Array>()
        .into()
}
