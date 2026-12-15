use keyhive::keyhive::CgkaSyncError;
use std::convert::Infallible;
use thiserror::Error;
use wasm_bindgen::prelude::*;

/// Why `addSelfTo` failed.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct JsCgkaSyncError(#[from] pub(crate) CgkaSyncError<Infallible>);

impl From<JsCgkaSyncError> for JsValue {
    fn from(err: JsCgkaSyncError) -> Self {
        let err = js_sys::Error::new(&err.to_string());
        err.set_name("CgkaSyncError");
        err.into()
    }
}
