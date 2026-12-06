//! Composite `MLDSA65-ECDSA-P384-SHA512` signatures ([RFC 10073]), as their
//! encoded bytes.
//!
//! A message `M` is signed through its _message representative_
//!
//! ```text
//! M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)
//! ```
//!
//! with `Prefix = "CompositeAlgorithmSignatures2025"`,
//! `Label = "COMPSIG-MLDSA65-ECDSA-P384-SHA512"`, and an empty `ctx`: Keyhive's
//! signed frames carry their own domain separation. ML-DSA-65 signs `M'` with
//! `Label` as its FIPS 204 context, and ECDSA P-384 signs `M'` with SHA-384.
//! A signature verifies only if both halves do, so it stands while either
//! ML-DSA-65 or P-384 does.
//!
//! [RFC 10073]: https://www.rfc-editor.org/rfc/rfc10073

use alloc::{sync::Arc, vec::Vec};
use core::fmt;
#[cfg(feature = "std")]
use dupe::Dupe;
use keyhive_codec::{
    error::DecodeError,
    traits::{decode_exact, Decode, Encode, StreamDecode},
};
use ml_dsa::{EncodedSignature, MlDsa65};
use sha2::{Digest as _, Sha512};

/// The composite's prefix (RFC 10073, Section 2.2).
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// The composite's label (RFC 10073, Section 6), which is also ML-DSA's
/// context string.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";

/// Length of a message representative with an empty context.
pub const REPRESENTATIVE_LEN: usize = 32 + 33 + 1 + 64;

/// `M' = Prefix ‖ Label ‖ 0x00 ‖ SHA-512(M)`: what both halves sign. A signer
/// outside this crate (WebCrypto, an HSM) signs this with ML-DSA-65 (context
/// [`LABEL`]) and ECDSA P-384 (SHA-384), and joins the halves with
/// [`Signature::from_fixed_halves`].
pub fn message_representative(message: &[u8]) -> [u8; REPRESENTATIVE_LEN] {
    let mut out = [0u8; REPRESENTATIVE_LEN];
    let (prefix, rest) = out.split_at_mut(PREFIX.len());
    let (label, rest) = rest.split_at_mut(LABEL.len());
    prefix.copy_from_slice(PREFIX);
    label.copy_from_slice(LABEL);
    rest[0] = 0; // len(ctx)
    rest[1..].copy_from_slice(&Sha512::digest(message));
    out
}

/// A composite signature: the 3309-byte ML-DSA-65 signature (`sigEncode`),
/// then the ECDSA P-384 signature as a DER `Ecdsa-Sig-Value` (8 to 104 bytes).
///
/// Holds the bytes as received. Decoding checks only the layout: the DER
/// header and its length. Each half is parsed (`sigDecode`, which rejects a
/// malformed hint or an out-of-range response; strict DER) only when
/// checked, by [`VerifyingKey::verify`](crate::verifying_key::VerifyingKey::verify),
/// so a malformed signature is a signature that does not verify.
///
/// Shared behind an [`Arc`]: signed statements are cloned out of their own
/// `Arc`s on the event and archive paths, and a clone is then a reference
/// count rather than 3.4 KB.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature(Arc<[u8]>);

impl Signature {
    /// Length of the ML-DSA-65 half.
    pub const ML_DSA_LEN: usize = 3309;

    /// Longest DER encoding of a P-384 ECDSA signature: a sequence of two
    /// 49-byte integers.
    pub const MAX_ECDSA_LEN: usize = 2 + 2 * (2 + 49);

    /// Longest composite signature.
    pub const MAX_LEN: usize = Self::ML_DSA_LEN + Self::MAX_ECDSA_LEN;

    /// Bytes shown by [`Debug`](fmt::Debug).
    const DEBUG_PREFIX: usize = 8;

    /// Wrap encoded signature bytes, checking only their layout.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] unless `bytes` is an ML-DSA-65 signature's length
    /// followed by exactly one DER sequence of at most
    /// [`Self::MAX_ECDSA_LEN`] bytes.
    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }

    /// A signature of `byte`s with a well-formed layout (an empty DER
    /// sequence for the ECDSA half). It never verifies: for fixtures and
    /// placeholders.
    pub fn filled(byte: u8) -> Self {
        let mut bytes = [byte; Self::ML_DSA_LEN + 2];
        bytes[Self::ML_DSA_LEN..].copy_from_slice(&[0x30, 0x00]);
        Signature(Arc::from(bytes.as_slice()))
    }

    /// The encoded signature.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Join an encoded ML-DSA-65 signature and an ECDSA P-384 signature in
    /// the fixed-width `r ‖ s` form WebCrypto returns, converting the latter
    /// to DER. Neither half is checked against a key.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] if the ML-DSA half is not 3309 bytes, or `r ‖ s` is not
    /// 96 bytes of two scalars in range.
    pub fn from_fixed_halves(ml_dsa: &[u8], ecdsa: &[u8]) -> Result<Self, DecodeError> {
        if ml_dsa.len() != Self::ML_DSA_LEN {
            return Err(DecodeError::InvalidField("signature"));
        }

        let ecdsa = p384::ecdsa::Signature::from_slice(ecdsa)
            .map_err(|_| DecodeError::InvalidField("signature"))?;
        let der = ecdsa.to_der();
        let mut bytes = Vec::with_capacity(Self::ML_DSA_LEN + der.len());
        bytes.extend_from_slice(ml_dsa);
        bytes.extend_from_slice(der.as_bytes());
        Ok(Signature(Arc::from(bytes)))
    }

    /// Join the two halves.
    pub(crate) fn from_parts(
        ml_dsa: &ml_dsa::Signature<MlDsa65>,
        ecdsa: &p384::ecdsa::Signature,
    ) -> Self {
        let der = ecdsa.to_der();
        let mut bytes = Vec::with_capacity(Self::ML_DSA_LEN + der.len());
        bytes.extend_from_slice(ml_dsa.encode().as_ref());
        bytes.extend_from_slice(der.as_bytes());
        Signature(Arc::from(bytes))
    }

    /// The ML-DSA-65 half, decoded; `None` if malformed.
    pub(crate) fn to_ml_dsa(&self) -> Option<ml_dsa::Signature<MlDsa65>> {
        let encoded: &[u8; Self::ML_DSA_LEN] = self.0[..Self::ML_DSA_LEN]
            .try_into()
            .expect("decoding checked the length");
        ml_dsa::Signature::decode(<&EncodedSignature<MlDsa65>>::from(encoded))
    }

    /// The ECDSA P-384 half, decoded as strict DER; `None` if malformed.
    pub(crate) fn to_ecdsa(&self) -> Option<p384::ecdsa::Signature> {
        p384::ecdsa::Signature::from_der(&self.0[Self::ML_DSA_LEN..]).ok()
    }
}

#[cfg(feature = "std")]
impl Dupe for Signature {}

/// A prefix, so that test output stays readable.
impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature(")?;
        for byte in &self.0[..Self::DEBUG_PREFIX] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…)")
    }
}

/// The signature's bytes, as they are.
impl Encode for Signature {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

impl Decode for Signature {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

/// Self-delimiting: the ML-DSA half has a fixed length, and the DER sequence
/// after it states its own (short-form) length.
impl StreamDecode for Signature {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let der = bytes
            .get(Self::ML_DSA_LEN..)
            .ok_or(DecodeError::UnexpectedEnd)?;
        let (&tag, rest) = der.split_first().ok_or(DecodeError::UnexpectedEnd)?;
        let (&len, _) = rest.split_first().ok_or(DecodeError::UnexpectedEnd)?;
        if tag != 0x30 || usize::from(len) + 2 > Self::MAX_ECDSA_LEN {
            return Err(DecodeError::InvalidField("signature"));
        }

        let total = Self::ML_DSA_LEN + 2 + usize::from(len);
        if bytes.len() < total {
            return Err(DecodeError::UnexpectedEnd);
        }

        let (signature, rest) = bytes.split_at(total);
        Ok((Signature(Arc::from(signature)), rest))
    }
}

/// Any ML-DSA bytes and any DER body; almost all of them do not verify.
#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Signature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let ml_dsa: [u8; Self::ML_DSA_LEN] = u.arbitrary()?;
        let len = u.int_in_range(0..=Self::MAX_ECDSA_LEN - 2)?;
        let mut bytes = Vec::with_capacity(Self::ML_DSA_LEN + 2 + len);
        bytes.extend_from_slice(&ml_dsa);
        bytes.extend_from_slice(&[0x30, u8::try_from(len).expect("at most 102")]);
        bytes.extend_from_slice(u.bytes(len)?);
        Ok(Signature(Arc::from(bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::{sync_signer::SyncSignerBasic, SigningKey};

    fn signature() -> Signature {
        SigningKey::from_seed(&[1; 32])
            .try_sign_bytes_sync_basic(b"m")
            .expect("a key signs")
    }

    #[test]
    fn both_halves_decode_and_round_trip() {
        let signature = signature();
        let ml_dsa = signature.to_ml_dsa().expect("a fresh ML-DSA half decodes");
        let ecdsa = signature.to_ecdsa().expect("a fresh ECDSA half decodes");
        assert_eq!(Signature::from_parts(&ml_dsa, &ecdsa), signature);
        assert_eq!(
            Signature::from_fixed_halves(ml_dsa.encode().as_slice(), &ecdsa.to_bytes()),
            Ok(signature.clone())
        );
        assert_eq!(
            Signature::try_from_bytes(signature.as_bytes()),
            Ok(signature)
        );
    }

    #[test]
    fn a_decreasing_hint_count_does_not_decode() {
        // The last K = 6 bytes of the ML-DSA half are cumulative hint counts
        // per row, which must not decrease (FIPS 204 `HintBitUnpack`).
        let mut bytes = signature().as_bytes().to_vec();
        bytes[Signature::ML_DSA_LEN - 2] = 2;
        bytes[Signature::ML_DSA_LEN - 1] = 1;
        let signature = Signature::try_from_bytes(&bytes).expect("the layout is intact");
        assert!(signature.to_ml_dsa().is_none());
    }

    #[test]
    fn the_layout_is_checked() {
        let bytes = signature().as_bytes().to_vec();
        assert_eq!(
            Signature::try_from_bytes(&bytes[..bytes.len() - 1]),
            Err(DecodeError::UnexpectedEnd)
        );
        assert_eq!(
            Signature::try_from_bytes(&bytes[..Signature::ML_DSA_LEN]),
            Err(DecodeError::UnexpectedEnd)
        );

        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            Signature::try_from_bytes(&longer),
            Err(DecodeError::TrailingBytes)
        );

        let mut wrong_tag = bytes.clone();
        wrong_tag[Signature::ML_DSA_LEN] = 0x31;
        assert_eq!(
            Signature::try_from_bytes(&wrong_tag),
            Err(DecodeError::InvalidField("signature"))
        );

        let mut too_long = bytes;
        too_long[Signature::ML_DSA_LEN + 1] = 0x81;
        assert_eq!(
            Signature::try_from_bytes(&too_long),
            Err(DecodeError::InvalidField("signature"))
        );
    }

    #[test]
    fn the_representative_matches_rfc_10073() {
        let m_prime = message_representative(b"m");
        assert_eq!(&m_prime[..32], b"CompositeAlgorithmSignatures2025");
        assert_eq!(&m_prime[32..65], b"COMPSIG-MLDSA65-ECDSA-P384-SHA512");
        assert_eq!(m_prime[65], 0);
        assert_eq!(&m_prime[66..], Sha512::digest(b"m").as_slice());
    }

    #[test]
    #[cfg(feature = "arbitrary")]
    fn codec_laws() {
        keyhive_codec::laws::round_trip::<Signature>();
        keyhive_codec::laws::stream::<Signature>();
    }
}
