//! ML-DSA-65 signatures, as their encoded bytes.

use alloc::sync::Arc;
use core::fmt;
#[cfg(feature = "std")]
use dupe::Dupe;
use ml_dsa::{EncodedSignature, MlDsa65};

/// An ML-DSA-65 ([FIPS 204]) signature: its 3309 encoded bytes (`sigEncode`).
///
/// Holds the bytes as received. They are decoded (`sigDecode`, which rejects a
/// malformed hint or an out-of-range response) only when checked, by
/// [`Identifier::verify`](crate::identifier::Identifier::verify), so a
/// malformed signature is a signature that does not verify.
///
/// Shared behind an [`Arc`]: signed statements are cloned out of their own
/// `Arc`s on the event and archive paths, and a clone is then a reference
/// count rather than 3309 bytes.
///
/// [FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature(Arc<[u8; Self::LEN]>);

impl Signature {
    /// Length of an encoded ML-DSA-65 signature, in bytes.
    pub const LEN: usize = 3309;

    /// Bytes shown by [`Debug`](fmt::Debug).
    const DEBUG_PREFIX: usize = 8;

    /// Wrap encoded signature bytes. Nothing is checked until verification.
    pub fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Signature(Arc::new(bytes))
    }

    /// Copy encoded signature bytes straight to the heap, without a
    /// stack-sized temporary. Nothing is checked until verification.
    pub fn from_ref(bytes: &[u8; Self::LEN]) -> Self {
        Signature(
            Arc::<[u8]>::from(bytes.as_slice())
                .try_into()
                .expect("the slice has exactly `LEN` bytes"),
        )
    }

    /// The encoded signature.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The encoded signature, by value.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        *self.0
    }

    /// Decode for verification; `None` if the bytes are not a well-formed
    /// signature.
    pub(crate) fn to_ml_dsa(&self) -> Option<ml_dsa::Signature<MlDsa65>> {
        ml_dsa::Signature::decode(<&EncodedSignature<MlDsa65>>::from(&*self.0))
    }
}

impl From<&ml_dsa::Signature<MlDsa65>> for Signature {
    fn from(signature: &ml_dsa::Signature<MlDsa65>) -> Self {
        Signature::from_ref(signature.encode().as_ref())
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

/// Any bytes; almost all of them are malformed or do not verify.
#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Signature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        u.arbitrary().map(Signature::from_bytes)
    }

    fn size_hint(_depth: usize) -> (usize, Option<usize>) {
        (Self::LEN, Some(Self::LEN))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::{sync_signer::SyncSignerBasic, SigningKey};

    #[test]
    fn a_signature_round_trips_through_ml_dsa() {
        let signature = SigningKey::from_seed(&[1; 32].into())
            .try_sign_bytes_sync_basic(b"m")
            .expect("a key signs");
        let decoded = signature.to_ml_dsa().expect("a fresh signature decodes");
        assert_eq!(Signature::from(&decoded), signature);
    }

    #[test]
    fn a_decreasing_hint_count_does_not_decode() {
        // The last K = 4 bytes are cumulative hint counts per row, which must
        // not decrease (FIPS 204 `HintBitUnpack`).
        let mut bytes = [0u8; Signature::LEN];
        bytes[Signature::LEN - 4] = 2;
        bytes[Signature::LEN - 3] = 1;
        assert!(Signature::from_bytes(bytes).to_ml_dsa().is_none());
    }
}
