use keyhive_crypto::verifying_key::VerifyingKey;
use thiserror::Error;

/// An identifier this instance has never received.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0} is not known to this keyhive")]
pub struct NotFound(pub Box<VerifyingKey>);

impl NotFound {
    pub fn new(id: impl Into<VerifyingKey>) -> Self {
        NotFound(Box::new(id.into()))
    }
}
