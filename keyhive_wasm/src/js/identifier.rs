use keyhive_crypto::identifier::Identifier;
use thiserror::Error;
use wasm_bindgen::prelude::*;
use wasm_refgen::wasm_refgen;

#[wasm_bindgen(js_name = Identifier)]
#[derive(Debug, Clone)]
pub struct JsIdentifier(pub(crate) Identifier);

#[wasm_refgen(js_ref = JsIdentifierRef)]
#[wasm_bindgen(js_class = Identifier)]
impl JsIdentifier {
    /// Build an identifier from an encoded ML-DSA-44 verifying key (1312
    /// bytes).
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

/// An [`Identifier`] from its encoded key; any other length is refused.
pub(crate) fn parse_identifier(bytes: &[u8]) -> Result<Identifier, CannotParseIdentifier> {
    <&[u8; Identifier::LEN]>::try_from(bytes)
        .map(Identifier::from_ref)
        .map_err(|_| CannotParseIdentifier)
}

impl From<Identifier> for JsIdentifier {
    fn from(id: Identifier) -> Self {
        JsIdentifier(id)
    }
}

#[wasm_bindgen]
#[derive(Debug, Clone, Copy, Error)]
#[error("Cannot parse identifier")]
pub struct CannotParseIdentifier;
