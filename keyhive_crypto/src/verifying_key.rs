//! Identity: a composite `MLDSA65-ECDSA-P384-SHA512` verifying key
//! ([RFC 10073]), with a canonical codec.
//!
//! [RFC 10073]: https://www.rfc-editor.org/rfc/rfc10073

use crate::{
    identifier::Identifier,
    signable::{Kind, Kinded},
    signature::{message_representative, Signature, LABEL},
    signer::SigningKey,
    verifiable::Verifiable,
};
use alloc::{sync::Arc, vec::Vec};
use core::fmt;
#[cfg(feature = "std")]
use dupe::Dupe;
use keyhive_codec::{
    error::DecodeError,
    traits::{decode_exact, Decode, Encode, StreamDecode},
};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey as MlDsaVerifyingKey};
use p384::ecdsa::signature::Verifier;

/// A composite `MLDSA65-ECDSA-P384-SHA512` verifying key that names a
/// principal: the 1952-byte ML-DSA-65 key (`pkEncode`), then the 97-byte
/// uncompressed P-384 point.
///
/// Every principal, document, and group is a `VerifyingKey`; so is every node of
/// Keyline's authority graph. The type attaches no meaning to which is which.
///
/// Stored as its encoding, not as [`ml_dsa::VerifyingKey`], which caches the
/// expanded public matrix (about 16 KB). Every 1952-byte string encodes
/// exactly one ML-DSA key (`pkDecode` is total and `pkEncode` inverts it), and
/// construction checks that the P-384 point is on the curve, so each key has
/// exactly one `VerifyingKey`.
///
/// Shared behind an [`Arc`], so a clone is a reference count. Inline
/// 2 KB keys, copied into every async future that held one, overflowed
/// a 2 MB stack in debug builds. Equal keys decoded from different frames
/// are separate allocations unless interned through a
/// [`KeyTable`](crate::identifier::KeyTable).
///
/// The key's [`Identifier`] (its 32-byte digest) is computed once, when the
/// key is made: [`Hash`] hashes it rather than the 2 KB key, and equality
/// tries the allocation before the bytes. Order is by the encoded bytes.
///
/// Formatting: [`LowerHex`](fmt::LowerHex) shows the whole key (`{:#x}` adds
/// `0x`); [`Debug`](fmt::Debug) and [`Display`](fmt::Display) show a prefix of
/// its [`Identifier`], so logs from every layer name a key the same way.
///
/// [RFC 10073]: https://www.rfc-editor.org/rfc/rfc10073
#[derive(Clone)]
pub struct VerifyingKey(Arc<Encoded>);

/// A key's bytes and its identifier, allocated together.
struct Encoded {
    bytes: [u8; VerifyingKey::LEN],
    identifier: Identifier,
}

impl VerifyingKey {
    /// Length of an encoded composite verifying key, in bytes.
    pub const LEN: usize = Self::ML_DSA_LEN + Self::P384_LEN;

    /// Length of the ML-DSA-65 half.
    pub const ML_DSA_LEN: usize = 1952;

    /// Length of the P-384 half: an uncompressed SEC1 point.
    pub const P384_LEN: usize = 97;

    /// Bytes shown by [`Debug`](fmt::Debug): enough that two keys in one test
    /// almost never share them.
    const DEBUG_PREFIX: usize = 8;

    /// Bytes shown by [`Display`](fmt::Display), for logs.
    const DISPLAY_PREFIX: usize = 4;

    /// Check and wrap an encoded key, copying it straight to the heap.
    ///
    /// # Errors
    ///
    /// [`InvalidVerifyingKey`] if the P-384 half is not an uncompressed point on
    /// the curve. Every ML-DSA half is a key.
    pub fn try_from_ref(bytes: &[u8; Self::LEN]) -> Result<Self, InvalidVerifyingKey> {
        ecdsa_key(p384_half(bytes)).ok_or(InvalidVerifyingKey)?;
        Ok(Self::from_checked(bytes))
    }

    /// Decode the ML-DSA half to an [`ml_dsa::VerifyingKey`].
    ///
    /// Expands the public matrix from its seed, so this costs about as much
    /// as a verification. Decode once per batch of signatures from one key.
    pub fn ml_dsa_key(&self) -> MlDsaVerifyingKey<MlDsa65> {
        let encoded: &[u8; Self::ML_DSA_LEN] = self.0.bytes[..Self::ML_DSA_LEN]
            .try_into()
            .expect("the split leaves the ML-DSA half");
        MlDsaVerifyingKey::decode(<&EncodedVerifyingKey<MlDsa65>>::from(encoded))
    }

    /// Decode the P-384 half to an ECDSA verifying key.
    pub fn ecdsa_key(&self) -> p384::ecdsa::VerifyingKey {
        ecdsa_key(p384_half(&self.0.bytes)).expect("the point was checked at construction")
    }

    /// Check `signature` over `message` against this key: both halves must
    /// verify over the message representative (RFC 10073, Section 3.3). Both
    /// are always checked.
    ///
    /// ```
    /// # use rand::{rand_core::UnwrapErr, rngs::SysRng};
    /// use keyhive_crypto::{
    ///     signer::{memory::MemorySigner, sync_signer::SyncSignerBasic},
    ///     verifiable::Verifiable,
    /// };
    ///
    /// let signer = MemorySigner::generate(&mut UnwrapErr(SysRng));
    /// let signature = signer.try_sign_bytes_sync_basic(b"hello").unwrap();
    /// assert!(signer.verifying_key().verify(b"hello", &signature).is_ok());
    /// assert!(signer.verifying_key().verify(b"other", &signature).is_err());
    /// ```
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), BadSignature> {
        let representative = message_representative(message);
        let ml_dsa = signature.to_ml_dsa().is_some_and(|sig| {
            self.ml_dsa_key()
                .verify_with_context(&representative, LABEL, &sig)
        });
        let ecdsa = signature
            .to_ecdsa()
            .is_some_and(|sig| self.ecdsa_key().verify(&representative, &sig).is_ok());
        (ml_dsa & ecdsa).then_some(()).ok_or(BadSignature)
    }

    /// The encoded verifying key.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0.bytes
    }

    /// The encoded verifying key, by value.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0.bytes
    }

    /// The key's short name: BLAKE3 over its encoding, under
    /// [`Kind::VERIFYING_KEY`].
    pub fn identifier(&self) -> Identifier {
        self.0.identifier
    }

    /// Whether `self` and `other` are the same allocation, as keys interned
    /// through a [`KeyTable`](crate::identifier::KeyTable) are.
    pub fn shares_allocation_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Wrap bytes whose P-384 half is known to be valid, computing the
    /// identifier once.
    pub(crate) fn from_checked(bytes: &[u8; Self::LEN]) -> Self {
        let mut encoded = Arc::new(Encoded {
            bytes: [0; Self::LEN],
            identifier: Identifier::of_bytes(bytes),
        });
        Arc::get_mut(&mut encoded)
            .expect("a fresh Arc is unique")
            .bytes
            .copy_from_slice(bytes);
        VerifyingKey(encoded)
    }
}

/// A signing key's verifying key.
impl From<&SigningKey> for VerifyingKey {
    fn from(key: &SigningKey) -> Self {
        key.verifying_key().clone()
    }
}

impl Verifiable for VerifyingKey {
    fn verifying_key(&self) -> VerifyingKey {
        self.clone()
    }
}

#[cfg(feature = "std")]
impl Dupe for VerifyingKey {}

/// The allocation first, then the bytes.
impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.shares_allocation_with(other) || self.0.bytes == other.0.bytes
    }
}

impl Eq for VerifyingKey {}

/// By the encoded bytes.
impl Ord for VerifyingKey {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.0.bytes.cmp(&other.0.bytes)
    }
}

impl PartialOrd for VerifyingKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The identifier, not the 2 KB key: equal keys have equal identifiers.
impl core::hash::Hash for VerifyingKey {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.0.identifier.hash(state);
    }
}

/// Hashed to its [`Identifier`]; never signed as a payload of its own.
impl Kinded for VerifyingKey {
    const KIND: Kind = Kind::VERIFYING_KEY;
    const VERSION: u8 = 0;
}

/// A prefix of the identifier, so that test output stays readable;
/// [`LowerHex`](fmt::LowerHex) prints the whole key.
impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifyingKey(")?;
        for byte in &self.0.identifier.as_slice()[..Self::DEBUG_PREFIX] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…)")
    }
}

impl fmt::Display for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0.identifier.as_slice()[..Self::DISPLAY_PREFIX] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…")
    }
}

/// The whole key in hex; `{:#x}` prefixes `0x`.
impl fmt::LowerHex for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::hex::bytes_as_hex(self.0.bytes.iter(), f)
    }
}

impl Encode for VerifyingKey {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.bytes);
    }
}

impl Decode for VerifyingKey {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

/// Fixed-width, so prefix-free. Refuses a P-384 half that is not an
/// uncompressed point on the curve.
impl StreamDecode for VerifyingKey {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let (raw, rest) = bytes
            .split_first_chunk::<{ VerifyingKey::LEN }>()
            .ok_or(DecodeError::UnexpectedEnd)?;
        VerifyingKey::try_from_ref(raw)
            .map(|id| (id, rest))
            .map_err(|_| DecodeError::InvalidField("identifier"))
    }
}

/// The key of an arbitrary signing seed.
#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for VerifyingKey {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(SigningKey::from_seed(&u.arbitrary()?)
            .verifying_key()
            .clone())
    }

    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (32, Some(32))
    }
}

/// A signature that does not verify against a key and message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("signature does not verify")]
pub struct BadSignature;

/// Bytes whose P-384 half is not an uncompressed point on the curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not a composite ML-DSA-65 / ECDSA P-384 verifying key")]
pub struct InvalidVerifyingKey;

fn p384_half(bytes: &[u8; VerifyingKey::LEN]) -> &[u8] {
    &bytes[VerifyingKey::ML_DSA_LEN..]
}

fn ecdsa_key(point: &[u8]) -> Option<p384::ecdsa::VerifyingKey> {
    (point.first() == Some(&0x04))
        .then(|| p384::ecdsa::VerifyingKey::from_sec1_bytes(point).ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::sync_signer::SyncSignerBasic;
    use alloc::{format, string::String};

    fn key(n: u8) -> SigningKey {
        SigningKey::from_seed(&[n; 32])
    }

    fn sample() -> VerifyingKey {
        VerifyingKey::from(&key(7))
    }

    #[test]
    fn lower_hex_is_the_whole_key() {
        let id = sample();
        let hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex.len(), 2 * VerifyingKey::LEN);
        assert_eq!(format!("{id:x}"), hex);
        assert_eq!(format!("{id:#x}"), format!("0x{hex}"));
    }

    #[test]
    fn debug_and_display_show_a_prefix_of_the_identifier() {
        let id = sample();
        let hex: String = id
            .identifier()
            .as_slice()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(format!("{id:?}"), format!("VerifyingKey({}…)", &hex[..16]));
        assert_eq!(format!("{id}"), format!("{}…", &hex[..8]));
    }

    #[test]
    fn conversions_agree() {
        let id = sample();
        assert_eq!(VerifyingKey::try_from_ref(id.as_bytes()), Ok(id.clone()));
        assert_eq!(Verifiable::verifying_key(&id), id);
        assert_eq!(
            &id.as_bytes()[..VerifyingKey::ML_DSA_LEN],
            id.ml_dsa_key().encode().as_slice()
        );
    }

    #[test]
    fn distinct_seeds_give_distinct_identifiers() {
        assert_ne!(VerifyingKey::from(&key(1)), VerifyingKey::from(&key(2)));
    }

    #[test]
    fn verify_checks_key_message_and_signature() {
        let signature = key(1).try_sign_bytes_sync_basic(b"m").expect("a key signs");
        let id = VerifyingKey::from(&key(1));
        assert_eq!(id.verify(b"m", &signature), Ok(()));
        assert_eq!(id.verify(b"n", &signature), Err(BadSignature));
        assert_eq!(
            VerifyingKey::from(&key(2)).verify(b"m", &signature),
            Err(BadSignature)
        );
    }

    /// Either half alone is not enough: corrupting one half fails the whole
    /// signature.
    #[test]
    fn both_halves_must_verify() {
        let signature = key(1).try_sign_bytes_sync_basic(b"m").expect("a key signs");
        let id = VerifyingKey::from(&key(1));

        let mut ml_dsa_flipped = signature.as_bytes().to_vec();
        ml_dsa_flipped[0] ^= 1;
        let ml_dsa_flipped = Signature::try_from_bytes(&ml_dsa_flipped).expect("layout");
        assert_eq!(id.verify(b"m", &ml_dsa_flipped), Err(BadSignature));

        let mut ecdsa_flipped = signature.as_bytes().to_vec();
        let last = ecdsa_flipped.len() - 1;
        ecdsa_flipped[last] ^= 1;
        let ecdsa_flipped = Signature::try_from_bytes(&ecdsa_flipped).expect("layout");
        assert_eq!(id.verify(b"m", &ecdsa_flipped), Err(BadSignature));

        // Each half from a different key.
        let other = key(2).try_sign_bytes_sync_basic(b"m").expect("a key signs");
        let mut mixed = signature.as_bytes()[..Signature::ML_DSA_LEN].to_vec();
        mixed.extend_from_slice(&other.as_bytes()[Signature::ML_DSA_LEN..]);
        let mixed = Signature::try_from_bytes(&mixed).expect("layout");
        assert_eq!(id.verify(b"m", &mixed), Err(BadSignature));
    }

    #[test]
    fn decode_rejects_wrong_lengths_and_bad_points() {
        let bytes = *sample().as_bytes();
        assert_eq!(
            VerifyingKey::decode(&bytes[..VerifyingKey::LEN - 1]),
            Err(DecodeError::UnexpectedEnd)
        );
        assert_eq!(VerifyingKey::decode(&[]), Err(DecodeError::UnexpectedEnd));
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(
            VerifyingKey::decode(&longer),
            Err(DecodeError::TrailingBytes)
        );

        let mut off_curve = bytes;
        off_curve[VerifyingKey::LEN - 1] ^= 1;
        assert_eq!(
            VerifyingKey::decode(&off_curve),
            Err(DecodeError::InvalidField("identifier"))
        );
        let mut compressed_tag = bytes;
        compressed_tag[VerifyingKey::ML_DSA_LEN] = 0x02;
        assert_eq!(
            VerifyingKey::try_from_ref(&compressed_tag),
            Err(InvalidVerifyingKey)
        );
    }

    /// The `id-MLDSA65-ECDSA-P384-SHA512` case of the LAMPS test vectors
    /// (RFC 10073, Appendix E): its key, from its private key, and its two
    /// signatures, which verify.
    #[test]
    fn rfc_10073_test_vector() {
        use crate::signer::test_vectors::{CTX, M, PK, S, SK, S_WITH_CONTEXT};
        use ml_dsa::Keypair as _;
        use p384::ecdsa::signature::hazmat::PrehashVerifier as _;

        let pk: [u8; VerifyingKey::LEN] = hex(PK).try_into().expect("key length");
        let id = VerifyingKey::try_from_ref(&pk).expect("the vector's key is valid");

        // The private key: the ML-DSA seed, then an RFC 5915 `ECPrivateKey`.
        let sk = hex(SK);
        assert_eq!(&sk[32..39], &[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
        let ml_dsa = ml_dsa::SigningKey::<MlDsa65>::from_seed(
            <&ml_dsa::Seed>::try_from(&sk[..32]).expect("32-byte seed"),
        );
        assert_eq!(
            ml_dsa.verifying_key().encode().as_slice(),
            &pk[..VerifyingKey::ML_DSA_LEN]
        );
        let ecdsa = p384::ecdsa::SigningKey::from_slice(&sk[39..87]).expect("a scalar");
        assert_eq!(
            ecdsa.verifying_key().to_sec1_point(false).as_bytes(),
            &pk[VerifyingKey::ML_DSA_LEN..]
        );

        let s = Signature::try_from_bytes(&hex(S)).expect("the vector's layout");
        assert_eq!(id.verify(&hex(M), &s), Ok(()));
        assert_eq!(id.verify(b"another message", &s), Err(BadSignature));

        // With a context, which Keyhive never uses: build `M'` by hand.
        let ctx = hex(CTX);
        let mut representative = crate::signature::PREFIX.to_vec();
        representative.extend_from_slice(LABEL);
        representative.push(u8::try_from(ctx.len()).expect("a short context"));
        representative.extend_from_slice(&ctx);
        representative.extend_from_slice(&<sha2::Sha512 as sha2::Digest>::digest(hex(M)));
        let s = Signature::try_from_bytes(&hex(S_WITH_CONTEXT)).expect("the vector's layout");
        assert!(id.ml_dsa_key().verify_with_context(
            &representative,
            LABEL,
            &s.to_ml_dsa().expect("decodes")
        ));
        let digest = <sha2::Sha384 as sha2::Digest>::digest(&representative);
        assert!(id
            .ecdsa_key()
            .verify_prehash(&digest, &s.to_ecdsa().expect("decodes"))
            .is_ok());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("test vectors are hex"))
            .collect()
    }

    #[test]
    #[cfg(feature = "arbitrary")]
    fn codec_laws() {
        keyhive_codec::laws::round_trip::<VerifyingKey>();
        keyhive_codec::laws::canonical_near::<VerifyingKey>();
        keyhive_codec::laws::stream::<VerifyingKey>();
    }
}
