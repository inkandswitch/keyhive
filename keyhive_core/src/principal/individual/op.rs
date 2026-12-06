//! Operations for updating prekeys.

pub mod add_key;
pub mod rotate_key;

use self::{add_key::AddKeyOp, rotate_key::RotateKeyOp};
use crate::util::content_addressed_map::{CaMap, ContentAddressed};
use dupe::Dupe;
use keyhive_codec::{
    error::DecodeError,
    traits::{decode_exact, Decode, Encode, StreamDecode},
};
use keyhive_crypto::{
    digest::Digest,
    share_key::ShareKey,
    signable::Kind,
    signature::Signature,
    verifiable::Verifiable,
    verified::{header, Signed, Verified, VerifyError},
    verifying_key::VerifyingKey,
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

/// Operations for updating prekeys, verified.
///
/// A `KeyOp` holds a [`Verified`] statement, so a prekey operation whose
/// signature was never checked against its issuer cannot reach a prekey
/// state. One arrives as a [`SignedKeyOp`] and becomes a `KeyOp` only through
/// [`SignedKeyOp::verify`]; deserializing one verifies it too.
///
/// Note that the number of keys only ever increases.
/// This prevents the case where all keys are removed and the user is unable to be
/// added to a [`Cgka`][crate::cgka::Cgka].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeyOp {
    /// Add a new key.
    Add(Verified<AddKeyOp>),

    /// Retire and replace an existing key.
    Rotate(Verified<RotateKeyOp>),
}

impl KeyOp {
    pub fn new_key(&self) -> &ShareKey {
        match self {
            KeyOp::Add(add) => &add.payload().share_key,
            KeyOp::Rotate(rot) => &rot.payload().new,
        }
    }

    /// Who signed it: the individual whose prekeys it changes.
    pub fn issuer(&self) -> VerifyingKey {
        match self {
            KeyOp::Add(add) => add.issuer(),
            KeyOp::Rotate(rot) => rot.issuer(),
        }
    }

    /// Its statement's digest: who signed it and what it says.
    pub fn digest(&self) -> Digest<KeyOp> {
        match self {
            KeyOp::Add(add) => add.digest().coerce(),
            KeyOp::Rotate(rot) => rot.digest().coerce(),
        }
    }

    pub fn signature(&self) -> &Signature {
        match self {
            KeyOp::Add(add) => add.signed().signature(),
            KeyOp::Rotate(rot) => rot.signed().signature(),
        }
    }

    /// The signed form, for sending.
    pub fn signed(&self) -> SignedKeyOp {
        match self {
            KeyOp::Add(add) => SignedKeyOp::Add(Signed::clone(add.signed())),
            KeyOp::Rotate(rot) => SignedKeyOp::Rotate(Signed::clone(rot.signed())),
        }
    }

    /// This operation's signed frame, as a CGKA add's key proof.
    pub fn to_key_proof(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            KeyOp::Add(add) => add.signed().encode_into(&mut out),
            KeyOp::Rotate(rot) => rot.signed().encode_into(&mut out),
        }
        out
    }

    /// The prekey operation a CGKA add's key proof contains, if it is one and
    /// its signature verifies against its issuer.
    pub fn from_key_proof(bytes: &[u8]) -> Option<Self> {
        let signed = Signed::<AddKeyOp>::decode(bytes)
            .map(SignedKeyOp::Add)
            .or_else(|_| Signed::<RotateKeyOp>::decode(bytes).map(SignedKeyOp::Rotate))
            .ok()?;
        signed.verify().ok()
    }
}

/// Cheap: a [`Verified`] shares its signed form.
impl ContentAddressed for KeyOp {
    fn content_digest(&self) -> Digest<KeyOp> {
        self.digest()
    }
}

impl Dupe for KeyOp {
    fn dupe(&self) -> Self {
        self.clone()
    }
}

impl Verifiable for KeyOp {
    fn verifying_key(&self) -> VerifyingKey {
        match self {
            KeyOp::Add(add) => add.verifying_key(),
            KeyOp::Rotate(rot) => rot.verifying_key(),
        }
    }
}

impl From<Verified<AddKeyOp>> for KeyOp {
    fn from(add: Verified<AddKeyOp>) -> Self {
        KeyOp::Add(add)
    }
}

impl From<Verified<RotateKeyOp>> for KeyOp {
    fn from(rotate: Verified<RotateKeyOp>) -> Self {
        KeyOp::Rotate(rotate)
    }
}

impl From<KeyOp> for SignedKeyOp {
    fn from(op: KeyOp) -> Self {
        op.signed()
    }
}

impl TryFrom<SignedKeyOp> for KeyOp {
    type Error = VerifyError;

    fn try_from(signed: SignedKeyOp) -> Result<Self, Self::Error> {
        signed.verify()
    }
}

/// A prekey operation as received, not yet verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedKeyOp {
    /// Add a new key.
    Add(Signed<AddKeyOp>),

    /// Retire and replace an existing key.
    Rotate(Signed<RotateKeyOp>),
}

impl SignedKeyOp {
    /// Who claims to have signed it. Not checked until [`SignedKeyOp::verify`].
    pub fn issuer(&self) -> VerifyingKey {
        match self {
            SignedKeyOp::Add(add) => add.issuer(),
            SignedKeyOp::Rotate(rot) => rot.issuer(),
        }
    }

    /// Decode the payload and check the signature against the issuer.
    pub fn verify(self) -> Result<KeyOp, VerifyError> {
        Ok(match self {
            SignedKeyOp::Add(add) => KeyOp::Add(add.verify()?),
            SignedKeyOp::Rotate(rot) => KeyOp::Rotate(rot.verify()?),
        })
    }
}

/// The operation's `KH` frame. Its kind tells an add (`P`) from a rotation
/// (`T`), so the encoding needs no tag of its own.
impl From<Signed<AddKeyOp>> for SignedKeyOp {
    fn from(add: Signed<AddKeyOp>) -> Self {
        SignedKeyOp::Add(add)
    }
}

impl From<Signed<RotateKeyOp>> for SignedKeyOp {
    fn from(rotate: Signed<RotateKeyOp>) -> Self {
        SignedKeyOp::Rotate(rotate)
    }
}

impl Encode for SignedKeyOp {
    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            SignedKeyOp::Add(add) => add.encode_into(out),
            SignedKeyOp::Rotate(rot) => rot.encode_into(out),
        }
    }
}

impl Decode for SignedKeyOp {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

impl StreamDecode for SignedKeyOp {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let (kind, _) = header(bytes)?;
        match Kind::from_u8(kind) {
            Some(Kind::ADD_KEY) => {
                let (add, rest) = Signed::decode_next(bytes)?;
                Ok((SignedKeyOp::Add(add), rest))
            }
            Some(Kind::ROTATE_KEY) => {
                let (rot, rest) = Signed::decode_next(bytes)?;
                Ok((SignedKeyOp::Rotate(rot), rest))
            }
            _ => Err(DecodeError::UnexpectedKind(kind)),
        }
    }
}

/// Key ops grouped by the identifier they belong to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyOps(HashMap<VerifyingKey, Vec<Arc<KeyOp>>>);

impl KeyOps {
    /// The ops belonging to `id`.
    pub fn get(&self, id: &VerifyingKey) -> Option<&[Arc<KeyOp>]> {
        self.0.get(id).map(Vec::as_slice)
    }

    /// The identifiers that have ops.
    pub fn keys(&self) -> impl Iterator<Item = &VerifyingKey> {
        self.0.keys()
    }

    /// The ops for each identifier.
    pub fn values(&self) -> impl Iterator<Item = &[Arc<KeyOp>]> {
        self.0.values().map(Vec::as_slice)
    }
}

impl From<HashMap<VerifyingKey, CaMap<KeyOp>>> for KeyOps {
    fn from(by_id: HashMap<VerifyingKey, CaMap<KeyOp>>) -> Self {
        KeyOps(
            by_id
                .into_iter()
                .map(|(id, ops)| (id, ops.into_values().collect()))
                .collect(),
        )
    }
}

impl IntoIterator for KeyOps {
    type Item = (VerifyingKey, Vec<Arc<KeyOp>>);
    type IntoIter = std::collections::hash_map::IntoIter<VerifyingKey, Vec<Arc<KeyOp>>>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Reachable prekey ops for all principals, with shared storage.
///
/// Instead of duplicating key ops across principals, the ops are stored
/// once in `ops` and each principal has an index into that shared map.
#[derive(Debug)]
pub struct AllReachablePrekeyOps {
    /// Key ops per identifier, computed once.
    pub ops: KeyOps,

    /// For each principal, the identifiers in `ops` whose prekey ops it is sent: its
    /// own plus every agent named by the certificates and CGKA ops it is sent.
    pub index: HashMap<VerifyingKey, HashSet<VerifyingKey>>,
}

impl AllReachablePrekeyOps {
    /// Returns the set of principal identifiers that have reachable ops.
    pub fn agents(&self) -> impl Iterator<Item = &VerifyingKey> {
        self.index.keys()
    }

    /// Returns an iterator over all reachable [`KeyOp`]s for the given principal
    /// (flattened across all source identifiers), or `None` if the principal is not
    /// in the index.
    pub fn ops_for_agent(
        &self,
        agent_id: &VerifyingKey,
    ) -> Option<impl Iterator<Item = &Arc<KeyOp>>> {
        self.index
            .get(agent_id)
            .map(|ids| ids.iter().filter_map(|id| self.ops.get(id)).flatten())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyhive_codec::{
        error::DecodeError,
        laws::{canonical_near, round_trip, stream},
        traits::{Decode, Encode, StreamDecode},
    };
    use keyhive_crypto::{share_key::ShareSecretKey, signer::memory::MemorySigner};
    use rand::{rngs::StdRng, SeedableRng};

    fn laws<T>()
    where
        T: for<'a> arbitrary::Arbitrary<'a>
            + core::fmt::Debug
            + Encode
            + PartialEq
            + StreamDecode
            + 'static,
    {
        round_trip::<T>();
        canonical_near::<T>();
        stream::<T>();
    }

    #[test]
    fn add_key_laws() {
        laws::<AddKeyOp>();
    }

    #[test]
    fn rotate_key_laws() {
        laws::<RotateKeyOp>();
    }

    fn fixtures() -> (MemorySigner, AddKeyOp, RotateKeyOp) {
        let signer = MemorySigner::from(keyhive_crypto::signer::SigningKey::from_seed(&[7; 32]));
        let mut rng = StdRng::seed_from_u64(7);
        let mut key = || ShareSecretKey::generate(&mut rng).share_key();
        let add = AddKeyOp { share_key: key() };
        let rotate = RotateKeyOp {
            old: add.share_key.dupe(),
            new: key(),
        };
        (signer, add, rotate)
    }

    /// Pins the frame of one add and one rotation signed by a fixed key: the
    /// `KH` tag, the kind (`P`, `T`), version 0, the issuer, the length, the
    /// payload and the signature. The layout is checked piece by piece and the
    /// whole frame by its BLAKE3 hash (signing here is deterministic in both
    /// halves).
    /// Changing the codec, the kind or the version must change this test on
    /// purpose.
    #[test]
    fn known_answer() {
        let (signer, add, rotate) = fixtures();
        let add = Verified::sign_sync(&add, &signer).expect("signs");
        let rotate = Verified::sign_sync(&rotate, &signer).expect("signs");
        for (frame, kind, payload_len, signature_len, digest) in [
            (
                add.signed().encode().into_bytes(),
                b'P',
                ShareKey::LEN,
                add.signed().signature().as_bytes().len(),
                "cf0ceee49cf155a2037874e4c5fa0cdc47c125fbbfc995355d836da582107362",
            ),
            (
                rotate.signed().encode().into_bytes(),
                b'T',
                2 * ShareKey::LEN,
                rotate.signed().signature().as_bytes().len(),
                "055bb66665fd0e5c0f68d0b5b46fc7c57fcba944a703953ff8c4e6d21692914e",
            ),
        ] {
            let (head, rest) = frame.split_at(4);
            assert_eq!(head, [b'K', b'H', kind, 0]);
            let (issuer, rest) = rest.split_at(VerifyingKey::LEN);
            assert_eq!(issuer, signer.verifying_key().as_bytes());
            let len = (payload_len as u64).encode();
            let (len_prefix, rest) = rest.split_at(len.len());
            assert_eq!(len_prefix, len.as_bytes(), "the bijou64 payload length");
            assert_eq!(rest.len(), payload_len + signature_len);
            assert_eq!(blake3::hash(&frame).to_hex().as_str(), digest);
        }
    }

    #[test]
    fn a_rotation_to_the_same_key_does_not_decode() {
        let (_, add, _) = fixtures();
        let same = RotateKeyOp {
            old: add.share_key.dupe(),
            new: add.share_key,
        };
        assert_eq!(
            RotateKeyOp::decode(same.encode().as_bytes()),
            Err(DecodeError::InvalidField("new"))
        );
    }

    #[test]
    fn a_frame_of_one_kind_does_not_decode_as_the_other() {
        let (signer, _, rotate) = fixtures();
        let rotate = Verified::sign_sync(&rotate, &signer).expect("signs");
        let bytes = rotate.signed().encode();
        assert_eq!(
            Signed::<AddKeyOp>::decode(bytes.as_bytes()),
            Err(DecodeError::UnexpectedKind(b'T'))
        );
    }

    /// A signed key op is its frame, and reads back as the kind its frame says.
    #[test]
    fn a_signed_key_op_round_trips_through_its_frame() {
        let (signer, add, rotate) = fixtures();
        let ops = [
            SignedKeyOp::Add(
                Verified::sign_sync(&add, &signer)
                    .expect("signs")
                    .signed()
                    .as_ref()
                    .clone(),
            ),
            SignedKeyOp::Rotate(
                Verified::sign_sync(&rotate, &signer)
                    .expect("signs")
                    .signed()
                    .as_ref()
                    .clone(),
            ),
        ];
        for op in ops {
            let bytes = op.encode();
            assert_eq!(SignedKeyOp::decode(bytes.as_bytes()), Ok(op));
        }
    }

    #[test]
    fn a_signed_key_op_refuses_a_frame_of_another_kind() {
        let bytes = [b"KHD\x00".as_slice(), &[0; 32 + 1 + 64]].concat();
        assert_eq!(
            SignedKeyOp::decode(&bytes),
            Err(DecodeError::UnexpectedKind(b'D'))
        );
    }

    /// A key op travels as its signed frame, and becomes a key op again only
    /// if its signature verifies.
    #[test]
    fn a_key_op_round_trips_through_its_frame_only_if_it_verifies() {
        let (signer, add, _) = fixtures();
        let op = KeyOp::Add(Verified::sign_sync(&add, &signer).expect("signs"));
        let bytes = SignedKeyOp::from(op.dupe()).encode();
        let decoded = SignedKeyOp::decode(bytes.as_bytes()).expect("decodes");
        assert_eq!(decoded.verify().expect("verifies"), op);

        let forged = SignedKeyOp::Add(Signed::new(op.issuer(), add.encode(), Signature::filled(0)));
        let decoded = SignedKeyOp::decode(forged.encode().as_bytes()).expect("decodes");
        assert!(decoded.verify().is_err());
    }
}
