use dupe::Dupe;
use keyhive_crypto::{signer::SigningKey, verifiable::Verifiable, verifying_key::VerifyingKey};
use std::fmt;

/// A group identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupId(pub(crate) VerifyingKey);

impl GroupId {
    /// Lift a generic identifier to a group identifier.
    pub fn new(id: VerifyingKey) -> Self {
        Self(id)
    }

    pub fn to_bytes(&self) -> [u8; VerifyingKey::LEN] {
        self.0.to_bytes()
    }

    pub fn as_bytes(&self) -> &[u8; VerifyingKey::LEN] {
        self.0.as_bytes()
    }

    pub fn as_slice(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl Dupe for GroupId {}

impl From<VerifyingKey> for GroupId {
    fn from(id: VerifyingKey) -> Self {
        GroupId(id)
    }
}

impl From<GroupId> for VerifyingKey {
    fn from(id: GroupId) -> Self {
        id.0
    }
}

impl From<&SigningKey> for GroupId {
    fn from(key: &SigningKey) -> Self {
        GroupId(VerifyingKey::from(key))
    }
}

impl Verifiable for GroupId {
    fn verifying_key(&self) -> VerifyingKey {
        self.0.dupe()
    }
}

/// The whole key, `0x`-prefixed.
impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}
