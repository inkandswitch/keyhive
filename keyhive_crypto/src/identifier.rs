//! Identity: an ML-DSA-65 verifying key, with a canonical codec.

use crate::{signature::Signature, signer::SigningKey, verifiable::Verifiable};
use alloc::{sync::Arc, vec::Vec};
use core::fmt;
#[cfg(feature = "std")]
use dupe::Dupe;
use keyhive_codec::{
    error::DecodeError,
    traits::{decode_exact, Decode, Encode, StreamDecode},
};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey};

/// An ML-DSA-65 ([FIPS 204]) verifying key that names a principal.
///
/// Every principal, document, and group is an `Identifier`; so is every node of
/// Keyline's authority graph. The type attaches no meaning to which is which.
///
/// Stored as the 1952-byte encoded key (`pkEncode`), not as
/// [`ml_dsa::VerifyingKey`], which caches the expanded public matrix (about
/// 16 KB). Every 1952-byte string is the encoding of exactly one key
/// (`pkDecode` is total and `pkEncode` inverts it), so construction cannot fail
/// and each key has exactly one `Identifier`.
///
/// Shared behind an [`Arc`], so a clone is a reference count. Inline
/// 1952-byte keys, copied into every async future that held one, overflowed
/// a 2 MB stack in debug builds. Equal keys decoded from different frames
/// are separate allocations; interning them is left until profiling asks.
///
/// Formatting: [`LowerHex`](fmt::LowerHex) shows the whole key (`{:#x}` adds
/// `0x`); [`Debug`](fmt::Debug) and [`Display`](fmt::Display) show a prefix,
/// for test output and logs.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identifier(Arc<[u8; Self::LEN]>);

impl Identifier {
    /// Length of an encoded ML-DSA-65 verifying key, in bytes.
    pub const LEN: usize = 1952;

    /// Bytes shown by [`Debug`](fmt::Debug): enough that two keys in one test
    /// almost never share them.
    const DEBUG_PREFIX: usize = 8;

    /// Bytes shown by [`Display`](fmt::Display), for logs.
    const DISPLAY_PREFIX: usize = 4;

    /// Construct from the encoded key. Every byte string of this length is a
    /// key.
    pub fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Identifier(Arc::new(bytes))
    }

    /// Copy the encoded key straight to the heap, without a stack-sized
    /// temporary.
    pub fn from_ref(bytes: &[u8; Self::LEN]) -> Self {
        Identifier(
            Arc::<[u8]>::from(bytes.as_slice())
                .try_into()
                .expect("the slice has exactly `LEN` bytes"),
        )
    }

    /// Decode to an [`ml_dsa::VerifyingKey`], for signature verification.
    ///
    /// Expands the public matrix from its seed, so this costs about as much
    /// as a verification. Decode once per batch of signatures from one key.
    pub fn ml_dsa_key(&self) -> VerifyingKey<MlDsa65> {
        VerifyingKey::decode(<&EncodedVerifyingKey<MlDsa65>>::from(&*self.0))
    }

    /// Check `signature` over `message` against this key (FIPS 204
    /// `ML-DSA.Verify`, empty context).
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
        signature
            .to_ml_dsa()
            .filter(|sig| self.ml_dsa_key().verify_with_context(message, &[], sig))
            .map(|_| ())
            .ok_or(BadSignature)
    }

    /// The encoded verifying key.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The encoded verifying key, by value.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        *self.0
    }
}

/// A signing key's verifying key.
impl From<&SigningKey> for Identifier {
    fn from(key: &SigningKey) -> Self {
        let key: &VerifyingKey<MlDsa65> = key.as_ref();
        Identifier::from(key)
    }
}

impl From<&VerifyingKey<MlDsa65>> for Identifier {
    fn from(key: &VerifyingKey<MlDsa65>) -> Self {
        Identifier::from_ref(key.encode().as_ref())
    }
}

impl From<Identifier> for VerifyingKey<MlDsa65> {
    fn from(id: Identifier) -> Self {
        id.ml_dsa_key()
    }
}

impl Verifiable for Identifier {
    fn verifying_key(&self) -> Identifier {
        self.clone()
    }
}

#[cfg(feature = "std")]
impl Dupe for Identifier {}

/// A prefix, so that test output stays readable; [`LowerHex`](fmt::LowerHex)
/// prints the whole key.
impl fmt::Debug for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identifier(")?;
        for byte in &self.0[..Self::DEBUG_PREFIX] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…)")
    }
}

impl fmt::Display for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0[..Self::DISPLAY_PREFIX] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…")
    }
}

/// The whole key in hex; `{:#x}` prefixes `0x`.
impl fmt::LowerHex for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::hex::bytes_as_hex(self.0.iter(), f)
    }
}

impl Encode for Identifier {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0.as_slice());
    }
}

impl Decode for Identifier {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

/// Fixed-width, so prefix-free.
impl StreamDecode for Identifier {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let (raw, rest) = bytes
            .split_first_chunk::<{ Identifier::LEN }>()
            .ok_or(DecodeError::UnexpectedEnd)?;
        Ok((Identifier::from_ref(raw), rest))
    }
}

/// Any bytes: every 1952-byte string is a key. Use a signer's key where the
/// test needs signatures that verify.
#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Identifier {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        u.arbitrary().map(Identifier::from_bytes)
    }

    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (Self::LEN, Some(Self::LEN))
    }
}

/// A signature that does not verify against a key and message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("signature does not verify")]
pub struct BadSignature;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::sync_signer::SyncSignerBasic;
    use alloc::{format, string::String};

    fn key(n: u8) -> SigningKey {
        SigningKey::from_seed(&[n; 32].into())
    }

    fn sample() -> Identifier {
        Identifier::from(&key(7))
    }

    #[test]
    fn lower_hex_is_the_whole_key() {
        let id = sample();
        let hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex.len(), 2 * Identifier::LEN);
        assert_eq!(format!("{id:x}"), hex);
        assert_eq!(format!("{id:#x}"), format!("0x{hex}"));
    }

    #[test]
    fn debug_and_display_show_a_prefix() {
        let id = sample();
        let hex: String = id.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(format!("{id:?}"), format!("Identifier({}…)", &hex[..16]));
        assert_eq!(format!("{id}"), format!("{}…", &hex[..8]));
    }

    #[test]
    fn conversions_agree() {
        let id = sample();
        let key = id.ml_dsa_key();
        assert_eq!(&id.to_bytes(), id.as_bytes());
        assert_eq!(Identifier::from(&key), id);
        assert_eq!(VerifyingKey::from(id.clone()), key);
        assert_eq!(Identifier::from_bytes(id.to_bytes()), id);
        assert_eq!(Verifiable::verifying_key(&id), id);
        assert_eq!(Identifier::from_ref(id.as_bytes()), id);
    }

    #[test]
    fn distinct_seeds_give_distinct_identifiers() {
        assert_ne!(Identifier::from(&key(1)), Identifier::from(&key(2)));
    }

    #[test]
    fn verify_checks_key_message_and_signature() {
        let signature = key(1).try_sign_bytes_sync_basic(b"m").expect("a key signs");
        let id = Identifier::from(&key(1));
        assert_eq!(id.verify(b"m", &signature), Ok(()));
        assert_eq!(id.verify(b"n", &signature), Err(BadSignature));
        assert_eq!(
            Identifier::from(&key(2)).verify(b"m", &signature),
            Err(BadSignature)
        );

        let mut flipped = signature.to_bytes();
        flipped[0] ^= 1;
        assert_eq!(
            id.verify(b"m", &Signature::from_bytes(flipped)),
            Err(BadSignature)
        );
    }

    #[test]
    fn decode_rejects_wrong_lengths_distinctly() {
        let bytes = sample().to_bytes();
        assert_eq!(
            Identifier::decode(&bytes[..Identifier::LEN - 1]),
            Err(DecodeError::UnexpectedEnd)
        );
        assert_eq!(Identifier::decode(&[]), Err(DecodeError::UnexpectedEnd));
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(Identifier::decode(&longer), Err(DecodeError::TrailingBytes));
    }

    #[test]
    #[cfg(feature = "arbitrary")]
    fn codec_laws() {
        keyhive_codec::laws::round_trip::<Identifier>();
        keyhive_codec::laws::canonical_near::<Identifier>();
        keyhive_codec::laws::stream::<Identifier>();
    }

    /// `pkDecode` then `pkEncode` is the identity on every byte string, which
    /// is what makes construction infallible and the encoding canonical.
    #[test]
    #[cfg(feature = "arbitrary")]
    fn every_encoding_round_trips_through_the_ml_dsa_key() {
        bolero::check!()
            .with_arbitrary::<Identifier>()
            .for_each(|id| {
                assert_eq!(&Identifier::from(&id.ml_dsa_key()), id);
                assert_eq!(Identifier::decode(id.as_bytes()).as_ref(), Ok(id));
            });
    }
}
