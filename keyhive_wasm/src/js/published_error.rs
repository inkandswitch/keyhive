use keyhive::{keyline::power::IsAdmin, published::PublishedError};
use std::convert::Infallible;
use thiserror::Error;
use wasm_bindgen::JsValue;

#[derive(Debug, Error)]
pub enum JsPublishedError {
    #[error(transparent)]
    Published(#[from] PublishedError<Infallible>),

    /// A published key cannot carry `Admin`.
    #[error(transparent)]
    IsAdmin(#[from] IsAdmin),
}

impl From<JsPublishedError> for JsValue {
    fn from(err: JsPublishedError) -> Self {
        let err = js_sys::Error::new(&err.to_string());
        err.set_name("PublishedError");
        err.into()
    }
}
