//! The key to a published document or group.

use super::{
    archive::JsSerializationError, change_id::JsChangeId, identifier::JsIdentifier,
    individual_id::JsIndividualId,
};
use keyhive::{keyhive_codec::traits::Decode, published::PublishedKey};
use wasm_bindgen::prelude::*;

/// Access to a document or group, handed out as a key: whoever imports it
/// with `Keyhive.importPublishedKey` gets the key's power through their own
/// identity. Made by `Keyhive.publish` (read access for anyone) or
/// `Keyhive.issuePublishedKey` (any power but admin).
#[wasm_bindgen(js_name = PublishedKey)]
#[derive(Debug)]
pub struct JsPublishedKey(pub(crate) PublishedKey<JsChangeId>);

#[wasm_bindgen(js_class = PublishedKey)]
impl JsPublishedKey {
    /// Parse the bytes from `toBytes`.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: &[u8]) -> Result<JsPublishedKey, JsSerializationError> {
        Ok(JsPublishedKey(PublishedKey::decode(bytes)?))
    }

    /// The key's bytes, to hand out. They hold secret keys: do not log them.
    /// They are copied straight into a JS array, which Keyhive cannot wipe:
    /// call `fill(0)` on it when done. The Wasm buffer they came from is
    /// wiped.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.0.encode_zeroizing().as_slice())
    }

    /// The document or group the key gives access to.
    #[wasm_bindgen(getter)]
    pub fn resource(&self) -> JsIdentifier {
        JsIdentifier(self.0.resource())
    }

    /// The identity to revoke to withdraw the key: pass it to
    /// `Keyhive.unpublish`.
    #[wasm_bindgen(getter)]
    pub fn id(&self) -> JsIndividualId {
        JsIndividualId(self.0.id())
    }

    /// The identity whose power importing delegates.
    #[wasm_bindgen(getter)]
    pub fn delegator(&self) -> JsIndividualId {
        JsIndividualId(self.0.delegator())
    }

    /// The member holders read as, if the key carries one.
    #[wasm_bindgen(getter)]
    pub fn reader(&self) -> Option<JsIndividualId> {
        self.0.reader().map(JsIndividualId)
    }
}
