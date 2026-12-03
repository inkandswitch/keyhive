use ::keyhive::keyhive_core::keyhive::GenerateGroupError;
use std::convert::Infallible;
use thiserror::Error;
use wasm_bindgen::prelude::*;

#[derive(Debug, Error)]
pub enum JsGenerateGroupError {
    /// Generating the group failed.
    #[error(transparent)]
    GenerateGroup(#[from] GenerateGroupError<Infallible>),
}

impl From<JsGenerateGroupError> for JsValue {
    fn from(err: JsGenerateGroupError) -> Self {
        let err = js_sys::Error::new(&err.to_string());
        err.set_name("GenerateGroupError");
        err.into()
    }
}
