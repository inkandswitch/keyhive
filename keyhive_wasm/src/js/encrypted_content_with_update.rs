use super::{
    change_id::JsChangeId, encrypted::JsEncrypted, signed_cgka_operation::JsSignedCgkaOperation,
};
use ::keyhive::keyhive_core::principal::document::EncryptedContentWithUpdate;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = EncryptedContentWithUpdate)]
#[derive(Debug, Clone)]
pub struct JsEncryptedContentWithUpdate(pub(crate) EncryptedContentWithUpdate<JsChangeId>);

#[wasm_bindgen(js_class = EncryptedContentWithUpdate)]
impl JsEncryptedContentWithUpdate {
    #[wasm_bindgen(js_name = encryptedContent)]
    pub fn encrypted_content(&self) -> JsEncrypted {
        self.0.encrypted_content().clone().into()
    }

    #[wasm_bindgen(js_name = updateOp)]
    pub fn update_op(&self) -> Option<JsSignedCgkaOperation> {
        self.0.update_op().map(|op| op.clone().into())
    }
}

impl From<EncryptedContentWithUpdate<JsChangeId>> for JsEncryptedContentWithUpdate {
    fn from(inner: EncryptedContentWithUpdate<JsChangeId>) -> Self {
        JsEncryptedContentWithUpdate(inner)
    }
}
