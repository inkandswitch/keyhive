use crate::js::identifier::{parse_identifier, CannotParseIdentifier, JsIdentifier};
use dupe::Dupe;
use keyhive_core::principal::individual::id::IndividualId;
use keyhive_crypto::verifying_key::VerifyingKey;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = IndividualId)]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JsIndividualId(pub(crate) IndividualId);

#[wasm_bindgen(js_class = IndividualId)]
impl JsIndividualId {
    /// Build an individual id from its encoded composite verifying key (2049 bytes).
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: Vec<u8>) -> Result<Self, CannotParseIdentifier> {
        let id = parse_identifier(&bytes)?;
        Ok(Self(IndividualId(id)))
    }

    #[wasm_bindgen(js_name = toString)]
    pub fn to_js_string(&self) -> String {
        self.0.to_string()
    }

    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    #[wasm_bindgen(js_name = toIdentifier)]
    pub fn to_identifier(&self) -> JsIdentifier {
        JsIdentifier(VerifyingKey::from(self.0.dupe()))
    }
}

impl From<IndividualId> for JsIndividualId {
    fn from(individual_id: IndividualId) -> Self {
        JsIndividualId(individual_id)
    }
}
