use ::keyhive::keyhive_crypto::share_key::ShareKey;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = ShareKey)]
#[derive(Debug, Clone, Copy)]
pub struct JsShareKey(pub(crate) ShareKey);

impl From<ShareKey> for JsShareKey {
    fn from(inner: ShareKey) -> Self {
        JsShareKey(inner)
    }
}
