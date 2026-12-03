use std::{convert::Infallible, sync::Arc};

use super::{
    change_id::JsChangeId,
    ciphertext_store::JsCiphertextStore,
    keyhive::{InnerKeyhive, JsKeyhive},
    signer::JsSigner,
};
use ::keyhive::{
    keyhive_codec::{error::DecodeError, traits::Decode},
    keyhive_core::{archive::Archive, keyhive::TryFromArchiveError},
    keyline_memory::MemoryKeyline,
};
use futures::lock::Mutex;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use thiserror::Error;
use wasm_bindgen::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq)]
#[wasm_bindgen(js_name = Archive)]
pub struct JsArchive(pub(crate) Archive<JsChangeId>);

#[wasm_bindgen(js_class = Archive)]
impl JsArchive {
    #[wasm_bindgen(constructor)]
    pub fn try_from_bytes(bytes: &[u8]) -> Result<JsArchive, JsSerializationError> {
        Archive::decode(bytes)
            .map(JsArchive)
            .map_err(JsSerializationError)
    }

    /// The archive's bytes. They hold this replica's secret keys: do not log
    /// them, or store them unencrypted. They are copied straight into a JS
    /// array, which Keyhive cannot wipe: call `fill(0)` on it when done. The
    /// Wasm buffer they came from is wiped.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> js_sys::Uint8Array {
        js_sys::Uint8Array::from(self.0.encode_zeroizing().as_slice())
    }

    #[wasm_bindgen(js_name = tryToKeyhive)]
    pub async fn try_to_keyhive(
        &self,
        ciphertext_store: &JsCiphertextStore,
        signer: &JsSigner,
        event_handler: &js_sys::Function,
    ) -> Result<JsKeyhive, JsTryFromArchiveError> {
        Ok(InnerKeyhive::try_from_archive(
            &self.0,
            signer.clone(),
            ciphertext_store.clone(),
            event_handler.clone().into(),
            MemoryKeyline::new(),
            Arc::new(Mutex::new(UnwrapErr(SysRng))),
        )
        .await
        .map_err(JsTryFromArchiveError)?
        .into())
    }
}

impl From<Archive<JsChangeId>> for JsArchive {
    fn from(inner: Archive<JsChangeId>) -> Self {
        JsArchive(inner)
    }
}

#[derive(Debug, Error)]
#[error(transparent)]
pub struct JsTryFromArchiveError(#[from] TryFromArchiveError<Infallible>);

impl From<JsTryFromArchiveError> for JsValue {
    fn from(err: JsTryFromArchiveError) -> Self {
        let err = js_sys::Error::new(&err.to_string());
        err.set_name("TryFromArchiveError");
        err.into()
    }
}

#[derive(Debug, Error)]
#[error(transparent)]
pub struct JsSerializationError(#[from] DecodeError);

impl From<JsSerializationError> for JsValue {
    fn from(err: JsSerializationError) -> Self {
        let err = js_sys::Error::new(&err.to_string());
        err.set_name("SerializationError");
        err.into()
    }
}
