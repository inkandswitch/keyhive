use dupe::Dupe;
use keyhive_crypto::{identifier::Identifier, signer::SigningKey, verifiable::Verifiable};
use std::fmt;

/// A group identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupId(pub(crate) Identifier);

impl GroupId {
    /// Lift a generic identifier to a group identifier.
    pub fn new(id: Identifier) -> Self {
        Self(id)
    }

    pub fn to_bytes(&self) -> [u8; Identifier::LEN] {
        self.0.to_bytes()
    }

    pub fn as_bytes(&self) -> &[u8; Identifier::LEN] {
        self.0.as_bytes()
    }

    pub fn as_slice(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl Dupe for GroupId {}

impl From<Identifier> for GroupId {
    fn from(id: Identifier) -> Self {
        GroupId(id)
    }
}

impl From<GroupId> for Identifier {
    fn from(id: GroupId) -> Self {
        id.0
    }
}

impl From<&SigningKey> for GroupId {
    fn from(key: &SigningKey) -> Self {
        GroupId(Identifier::from(key))
    }
}

impl Verifiable for GroupId {
    fn verifying_key(&self) -> Identifier {
        self.0.dupe()
    }
}

/// The whole key, `0x`-prefixed.
impl fmt::Display for GroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}
