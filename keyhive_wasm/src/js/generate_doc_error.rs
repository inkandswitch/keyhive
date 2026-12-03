use ::keyhive::keyhive_core::principal::document::GenerateDocError;
use std::convert::Infallible;
use thiserror::Error;
use wasm_bindgen::prelude::*;

#[derive(Debug, Error)]
pub enum JsGenerateDocError {
    /// Generating the document failed.
    #[error(transparent)]
    GenerateDoc(#[from] GenerateDocError<Infallible>),
}

impl From<JsGenerateDocError> for JsValue {
    fn from(err: JsGenerateDocError) -> Self {
        let err = js_sys::Error::new(&err.to_string());
        err.set_name("GenerateDocError");
        err.into()
    }
}
