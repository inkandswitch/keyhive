use crate::js::identifier::{parse_identifier, JsIdentifier};
use dupe::Dupe;
use keyhive_core::principal::document::id::DocumentId;
use keyhive_crypto::verifying_key::VerifyingKey;
use std::fmt;
use thiserror::Error;
use wasm_bindgen::prelude::*;
use wasm_refgen::wasm_refgen;

#[wasm_bindgen(js_name = DocumentId)]
#[derive(Debug, Clone)]
pub struct JsDocumentId(pub(crate) keyhive_core::principal::document::id::DocumentId);

#[wasm_refgen(js_ref = JsDocumentIdRef)]
#[wasm_bindgen(js_class = DocumentId)]
impl JsDocumentId {
    /// Build a document id from its encoded composite verifying key (2049 bytes).
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: Vec<u8>) -> Result<Self, JsParseDocIdError> {
        let id = parse_identifier(&bytes).map_err(|_| JsParseDocIdError)?;
        Ok(JsDocumentId(DocumentId::from(id)))
    }

    #[wasm_bindgen(js_name = toString)]
    pub fn to_js_string(&self) -> String {
        self.to_string()
    }

    #[wasm_bindgen(js_name = toJsValue)]
    pub fn to_js_value(&self) -> JsValue {
        JsValue::from(self.to_js_string())
    }

    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.as_bytes().to_vec()
    }

    #[wasm_bindgen(js_name = toIdentifier)]
    pub fn to_identifier(&self) -> JsIdentifier {
        JsIdentifier(VerifyingKey::from(self.0.dupe()))
    }
}

#[derive(Debug, Clone, Error)]
#[error("Failed to parse DocumentId from bytes")]
pub struct JsParseDocIdError;

impl From<JsParseDocIdError> for JsValue {
    fn from(err: JsParseDocIdError) -> Self {
        let err = js_sys::Error::new(&err.to_string());
        err.set_name("ParseDocIdError");
        err.into()
    }
}

impl fmt::Display for JsDocumentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
