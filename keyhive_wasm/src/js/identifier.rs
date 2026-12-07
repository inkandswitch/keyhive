use keyhive_crypto::verifying_key::VerifyingKey;
use thiserror::Error;
use wasm_bindgen::prelude::*;
use wasm_refgen::wasm_refgen;

#[wasm_bindgen(js_name = Identifier)]
#[derive(Debug, Clone)]
pub struct JsIdentifier(pub(crate) VerifyingKey);

#[wasm_refgen(js_ref = JsIdentifierRef)]
#[wasm_bindgen(js_class = Identifier)]
impl JsIdentifier {
    /// Build an identifier from an encoded composite verifying key: the
    /// 1952-byte ML-DSA-65 key, then the 97-byte uncompressed P-384 point.
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: Vec<u8>) -> Result<Self, CannotParseIdentifier> {
        parse_identifier(&bytes).map(JsIdentifier)
    }

    #[wasm_bindgen(js_name = toString)]
    pub fn to_js_string(&self) -> String {
        format!("{:#x}", self.0)
    }

    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.as_bytes().to_vec()
    }
}

/// A [`VerifyingKey`] from its encoded key; any other length, or a P-384 point
/// off the curve, is refused.
pub(crate) fn parse_identifier(bytes: &[u8]) -> Result<VerifyingKey, CannotParseIdentifier> {
    <&[u8; VerifyingKey::LEN]>::try_from(bytes)
        .map_err(|_| CannotParseIdentifier)
        .and_then(|bytes| VerifyingKey::try_from_ref(bytes).map_err(|_| CannotParseIdentifier))
}

impl From<VerifyingKey> for JsIdentifier {
    fn from(id: VerifyingKey) -> Self {
        JsIdentifier(id)
    }
}

#[wasm_bindgen]
#[derive(Debug, Clone, Copy, Error)]
#[error("Cannot parse identifier")]
pub struct CannotParseIdentifier;
