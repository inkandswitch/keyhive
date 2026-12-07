use super::{change_id::JsChangeId, document_id::JsDocumentId, identifier::JsIdentifier};
use dupe::Dupe;
use keyhive_core::content::heads::ContentHeads;
use keyhive_crypto::verifying_key::VerifyingKey;
use keyline::revocation::Revocation;
use wasm_bindgen::prelude::*;

/// A Keyline revocation: `issuer` withdraws the delegation `revoked` names.
#[wasm_bindgen(js_name = Revocation)]
#[derive(Debug, Clone)]
pub struct JsRevocation {
    pub(crate) issuer: VerifyingKey,
    pub(crate) revocation: Revocation<ContentHeads<JsChangeId>>,
}

#[wasm_bindgen(js_class = Revocation)]
impl JsRevocation {
    #[wasm_bindgen(getter)]
    pub fn issuer(&self) -> JsIdentifier {
        JsIdentifier(self.issuer.dupe())
    }

    /// The digest of the delegation revoked.
    #[wasm_bindgen(getter)]
    pub fn revoked(&self) -> Vec<u8> {
        self.revocation.revoke.as_slice().to_vec()
    }

    /// The content heads of `doc` the issuer had seen when revoking, if the
    /// revocation records them: content from the revoked member that does not
    /// causally precede them came after the revocation.
    pub fn retained(&self, doc: &JsDocumentId) -> Option<Vec<JsChangeId>> {
        let doc = VerifyingKey::from(doc.0.dupe());
        self.revocation
            .retain
            .get(&doc)
            .map(|heads| heads.as_slice().to_vec())
    }
}
