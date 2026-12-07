//! What ingesting a batch of events did, for JS.

use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

/// The events a batch left waiting on a dependency, and the events it
/// dropped because they can never apply.
#[wasm_bindgen(js_name = Ingested)]
#[derive(Debug, Clone)]
pub struct JsIngested {
    pub(crate) pending: Vec<Vec<u8>>,
    pub(crate) rejected: Vec<(Vec<u8>, String)>,
}

#[wasm_bindgen(js_class = Ingested)]
impl JsIngested {
    /// The encoded events kept to retry on the next ingest.
    #[wasm_bindgen(getter)]
    pub fn pending(&self) -> Array {
        self.pending
            .iter()
            .map(|bytes| JsValue::from(Uint8Array::from(bytes.as_slice())))
            .collect()
    }

    /// The dropped events, as `{ digest: Uint8Array, error: string }`.
    #[wasm_bindgen(getter)]
    pub fn rejected(&self) -> Result<Array, JsValue> {
        self.rejected
            .iter()
            .map(|(digest, error)| {
                let entry = Object::new();
                Reflect::set(
                    &entry,
                    &"digest".into(),
                    &Uint8Array::from(digest.as_slice()),
                )?;
                Reflect::set(&entry, &"error".into(), &error.into())?;
                Ok(JsValue::from(entry))
            })
            .collect()
    }
}
