use crate::principal::membered::id::MemberedId;
use beekem::id::TreeId;
use dupe::Dupe;
use keyhive_crypto::{signer::SigningKey, verifiable::Verifiable, verifying_key::VerifyingKey};
use std::fmt;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(any(test, feature = "arbitrary"), derive(arbitrary::Arbitrary))]
pub struct DocumentId(pub(crate) VerifyingKey);

impl DocumentId {
    #[cfg(any(feature = "test_utils", test))]
    pub fn generate<R: rand::CryptoRng>(csprng: &mut R) -> Self {
        Self::from(&keyhive_crypto::signer::generate_signing_key(csprng))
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

impl Dupe for DocumentId {}

impl From<VerifyingKey> for DocumentId {
    fn from(id: VerifyingKey) -> Self {
        DocumentId(id)
    }
}

impl From<DocumentId> for VerifyingKey {
    fn from(id: DocumentId) -> Self {
        id.0
    }
}

impl From<&SigningKey> for DocumentId {
    fn from(key: &SigningKey) -> Self {
        DocumentId(VerifyingKey::from(key))
    }
}

impl From<DocumentId> for MemberedId {
    fn from(id: DocumentId) -> MemberedId {
        MemberedId::DocumentId(id)
    }
}

impl From<TreeId> for DocumentId {
    fn from(tree: TreeId) -> Self {
        DocumentId(tree.id())
    }
}

impl From<DocumentId> for TreeId {
    fn from(id: DocumentId) -> Self {
        TreeId::from(id.0)
    }
}

impl Verifiable for DocumentId {
    fn verifying_key(&self) -> VerifyingKey {
        self.0.dupe()
    }
}

impl fmt::Debug for DocumentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DocumentId({self})")
    }
}

/// The whole key, `0x`-prefixed.
impl fmt::Display for DocumentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

/// Its identifier's bytes.
impl keyhive_codec::traits::Encode for DocumentId {
    fn encode_into(&self, out: &mut Vec<u8>) {
        self.0.encode_into(out);
    }
}

impl keyhive_codec::traits::Decode for DocumentId {
    fn decode(bytes: &[u8]) -> Result<Self, keyhive_codec::error::DecodeError> {
        keyhive_codec::traits::decode_exact(bytes)
    }
}

impl keyhive_codec::traits::StreamDecode for DocumentId {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), keyhive_codec::error::DecodeError> {
        let (id, rest) = VerifyingKey::decode_next(bytes)?;
        Ok((DocumentId(id), rest))
    }
}
