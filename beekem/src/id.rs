//! Identity newtypes for BeeKEM tree members and documents.
//!
//! Both wrap an [`Identifier`]: an ML-DSA-44 verifying key.

use core::fmt;
use keyhive_codec::{
    error::DecodeError,
    traits::{decode_exact, Decode, Encode, StreamDecode},
};
use keyhive_crypto::{identifier::Identifier, signer::SigningKey, verifiable::Verifiable};

/// A group member: the individual at a leaf of the tree.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MemberId(Identifier);

impl MemberId {
    /// The member's key.
    pub fn id(&self) -> Identifier {
        self.0.clone()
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

impl fmt::Debug for MemberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MemberId(")?;
        keyhive_crypto::hex::bytes_as_hex(self.as_bytes().iter(), f)?;
        write!(f, ")")
    }
}

impl fmt::Display for MemberId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x")?;
        keyhive_crypto::hex::bytes_as_hex(self.as_bytes().iter(), f)
    }
}

impl Verifiable for MemberId {
    fn verifying_key(&self) -> Identifier {
        self.0.clone()
    }
}

impl From<Identifier> for MemberId {
    fn from(id: Identifier) -> Self {
        Self(id)
    }
}

impl From<MemberId> for Identifier {
    fn from(member: MemberId) -> Self {
        member.0
    }
}

impl From<&SigningKey> for MemberId {
    fn from(key: &SigningKey) -> Self {
        Self(Identifier::from(key))
    }
}

impl Encode for MemberId {
    fn encode_into(&self, out: &mut alloc::vec::Vec<u8>) {
        self.0.encode_into(out);
    }
}

impl Decode for MemberId {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

impl StreamDecode for MemberId {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        Identifier::decode_next(bytes).map(|(id, rest)| (Self(id), rest))
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for MemberId {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        u.arbitrary().map(Self)
    }
}

/// A tree's document.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreeId(Identifier);

impl TreeId {
    /// The document's key.
    pub fn id(&self) -> Identifier {
        self.0.clone()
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

impl fmt::Debug for TreeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TreeId(")?;
        keyhive_crypto::hex::bytes_as_hex(self.as_bytes().iter(), f)?;
        write!(f, ")")
    }
}

impl fmt::Display for TreeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x")?;
        keyhive_crypto::hex::bytes_as_hex(self.as_bytes().iter(), f)
    }
}

impl Verifiable for TreeId {
    fn verifying_key(&self) -> Identifier {
        self.0.clone()
    }
}

impl From<Identifier> for TreeId {
    fn from(id: Identifier) -> Self {
        Self(id)
    }
}

impl From<TreeId> for Identifier {
    fn from(tree: TreeId) -> Self {
        tree.0
    }
}

impl From<&SigningKey> for TreeId {
    fn from(key: &SigningKey) -> Self {
        Self(Identifier::from(key))
    }
}

impl Encode for TreeId {
    fn encode_into(&self, out: &mut alloc::vec::Vec<u8>) {
        self.0.encode_into(out);
    }
}

impl Decode for TreeId {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

impl StreamDecode for TreeId {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        Identifier::decode_next(bytes).map(|(id, rest)| (Self(id), rest))
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for TreeId {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        u.arbitrary().map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_laws() {
        keyhive_codec::laws::round_trip::<MemberId>();
        keyhive_codec::laws::canonical_near::<MemberId>();
        keyhive_codec::laws::stream::<MemberId>();
        keyhive_codec::laws::round_trip::<TreeId>();
        keyhive_codec::laws::canonical_near::<TreeId>();
        keyhive_codec::laws::stream::<TreeId>();
    }

    /// A key comes back out as it went in, through `verifying_key` and
    /// through the conversions, for members and trees alike.
    #[test]
    fn keys_round_trip() {
        bolero::check!().with_type::<[u8; 32]>().for_each(|seed| {
            let key = SigningKey::from_seed(&(*seed).into());
            let id = Identifier::from(&key);

            let member = MemberId::from(&key);
            assert_eq!(member.verifying_key(), id);
            assert_eq!(Identifier::from(member.clone()), id);
            assert_eq!(MemberId::from(id.clone()), member);

            let tree = TreeId::from(&key);
            assert_eq!(tree.verifying_key(), id);
            assert_eq!(Identifier::from(tree.clone()), id);
            assert_eq!(TreeId::from(id), tree);
        });
    }
}
