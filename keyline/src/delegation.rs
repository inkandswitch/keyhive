//! Delegations: signed edges granting a power level over a subject.

use crate::{power::Power, revocation::RevocationId};
use alloc::vec::Vec;
use core::cmp::Ordering;
use keyhive_codec::{
    error::DecodeError,
    traits::{Decode, Encode},
};
use keyhive_crypto::{
    digest::Digest,
    signable::{Kind, Kinded},
    verifying_key::VerifyingKey,
};

/// An edge in the authority graph.
///
/// Reads: _the issuer asserts that `audience` may exercise `power` over
/// `subject`_. The issuer is whoever signs it, carried in the signed envelope
/// ([`Verified::issuer`](keyhive_crypto::verified::Verified::issuer)), not in
/// the payload. The edge rides the issuer's own standing over `subject`:
/// `audience` receives `min(power, issuer's effective power over subject)`.
/// The edge can be live only while the issuer has standing over `subject`;
/// revocations narrow that further (see [`crate::revocation::Revocation`]).
///
/// Anyone may issue a delegation over any subject. Issuing needs no Admin;
/// Admin matters for revocation reach.
///
/// # `citation`
///
/// Certificates are content-addressed, so an issuer re-issuing an identical
/// delegation produces the same digest: the same certificate. `citation` lets a
/// delegation identical to a revoked one be re-issued with a fresh digest. It
/// names the revocation the issuer is re-issuing past, and evaluation ignores
/// it. Absent means first issuance. When several revocations name the same
/// delegation, any of them serves. For why it names a revocation, and why not
/// a random nonce, see `design/keyline/alternatives.md`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Delegation {
    /// The key the delegation is issued to.
    pub audience: VerifyingKey,

    /// Scope: which subject's routes this edge may participate in. A role key
    /// here is membership in that role. A delegation the subject itself signs
    /// is a root edge: the subject grounding its own authority, which the evaluator treats like any other
    /// edge because every subject stands at `Admin` over itself by axiom.
    pub subject: VerifyingKey,

    /// Requested level; clamped by the issuer's own level, never raised.
    pub power: Power,

    /// The revocation this delegation is re-issued past. Ignored by evaluation.
    pub citation: Option<Digest<RevocationId>>,
}

impl Delegation {
    /// A first issuance: `audience` may exercise `power` over `subject`, with no
    /// `citation`. Whoever signs it is the issuer.
    pub fn new(audience: VerifyingKey, subject: VerifyingKey, power: Power) -> Self {
        Delegation {
            audience,
            subject,
            power,
            citation: None,
        }
    }

    /// Re-issue this delegation past a revocation, giving it a fresh hash.
    pub fn reissue(self, citation: Digest<RevocationId>) -> Self {
        Delegation {
            citation: Some(citation),
            ..self
        }
    }
}

impl Kinded for Delegation {
    const KIND: Kind = Kind::DELEGATION;
    const VERSION: u8 = 0;
}

// Fixed-width layout: audience ‖ subject ‖ power ‖ citation_tag ‖ citation?
// Placeholder until the bespoke codec lands; see design/keyline/implementation.md.

/// Encoded length without `citation`.
const BASE_LEN: usize = VerifyingKey::LEN * 2 + 1 + 1;

/// Encoded length with `citation`.
const CITATION_LEN: usize = BASE_LEN + Digest::<RevocationId>::LEN;

const CITATION_ABSENT: u8 = 0;
const CITATION_PRESENT: u8 = 1;

impl Encode for Delegation {
    fn encode_into(&self, out: &mut Vec<u8>) {
        self.audience.encode_into(out);
        self.subject.encode_into(out);
        self.power.encode_into(out);
        match &self.citation {
            None => out.push(CITATION_ABSENT),
            Some(citation) => {
                out.push(CITATION_PRESENT);
                out.extend_from_slice(citation.as_slice());
            }
        }
    }
}

impl Decode for Delegation {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < BASE_LEN {
            return Err(DecodeError::UnexpectedEnd);
        }

        let (ids, rest) = bytes.split_at(VerifyingKey::LEN * 2);
        let audience = VerifyingKey::decode(&ids[..VerifyingKey::LEN])?;
        let subject = VerifyingKey::decode(&ids[VerifyingKey::LEN..])?;
        let power = Power::decode(&rest[..1])?;

        let citation = match rest[1] {
            CITATION_ABSENT => {
                if bytes.len() != BASE_LEN {
                    return Err(DecodeError::TrailingBytes);
                }
                None
            }
            CITATION_PRESENT => match bytes.len().cmp(&CITATION_LEN) {
                Ordering::Less => return Err(DecodeError::UnexpectedEnd),
                Ordering::Greater => return Err(DecodeError::TrailingBytes),
                Ordering::Equal => {
                    let raw: [u8; Digest::<RevocationId>::LEN] = rest[2..]
                        .try_into()
                        .expect("exactly CITATION_LEN bytes leaves a digest after the tags");
                    Some(Digest::from(raw))
                }
            },
            other => return Err(DecodeError::InvalidTag(other)),
        };

        Ok(Delegation {
            audience,
            subject,
            power,
            citation,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Delegation {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let citation: Option<[u8; Digest::<RevocationId>::LEN]> = u.arbitrary()?;
        Ok(Delegation {
            audience: u.arbitrary()?,
            subject: u.arbitrary()?,
            power: u.arbitrary()?,
            citation: citation.map(Digest::from),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::id;
    use alloc::string::String;

    #[test]
    fn citation_changes_hash_and_nothing_else() {
        let d = Delegation::new(id(2), id(3), Power::Edit);
        let r = d.clone().reissue(Digest::from([9u8; 32]));
        assert_eq!(
            (&r.audience, &r.subject, r.power),
            (&d.audience, &d.subject, d.power)
        );
        assert_ne!(
            Digest::of(&id(1), &d.encode()),
            Digest::of(&id(1), &r.encode())
        );
    }

    #[test]
    fn encoded_lengths() {
        let d = Delegation::new(id(2), id(3), Power::Read);
        assert_eq!(d.encode().len(), BASE_LEN);
        assert_eq!(
            d.reissue(Digest::from([0u8; 32])).encode().len(),
            CITATION_LEN
        );
    }

    #[test]
    fn rejects_non_canonical() {
        let d = Delegation::new(id(2), id(3), Power::Read);
        let mut bytes = d.encode().into_bytes();

        // trailing byte after an absent `citation`
        bytes.push(0);
        assert_eq!(Delegation::decode(&bytes), Err(DecodeError::TrailingBytes));
        bytes.pop();

        // bad citation tag
        let last = bytes.len() - 1;
        bytes[last] = 2;
        assert_eq!(Delegation::decode(&bytes), Err(DecodeError::InvalidTag(2)));

        // bad power tag
        bytes[last] = 0;
        bytes[last - 1] = 7;
        assert_eq!(Delegation::decode(&bytes), Err(DecodeError::InvalidTag(7)));

        // present tag with too few bytes (restore a valid `power` first)
        bytes[last - 1] = Power::Read as u8;
        bytes[last] = 1;
        assert_eq!(Delegation::decode(&bytes), Err(DecodeError::UnexpectedEnd));

        // present tag with one byte too many
        let mut long = d.reissue(Digest::from([5u8; 32])).encode().into_bytes();
        long.push(0);
        assert_eq!(Delegation::decode(&long), Err(DecodeError::TrailingBytes));

        // truncated
        assert_eq!(
            Delegation::decode(&bytes[..10]),
            Err(DecodeError::UnexpectedEnd)
        );
    }

    #[test]
    #[cfg(feature = "arbitrary")]
    fn codec_laws() {
        bolero::check!()
            .with_arbitrary::<Delegation>()
            .for_each(|d| {
                let encoded = d.encode();
                let decoded = Delegation::decode(encoded.as_bytes()).expect("round trip");
                assert_eq!(&decoded, d);
            });
    }

    /// Pins the wire encoding of one fixed delegation, and its digest when
    /// `id(1)` issues it. Changing the codec, the version or the kind must
    /// change this test on purpose.
    #[test]
    fn known_answer() {
        let hex =
            |bytes: &[u8]| -> String { bytes.iter().map(|b| alloc::format!("{b:02x}")).collect() };
        let d = Delegation::new(id(2), id(3), Power::Edit);
        assert_eq!(
            hex(d.encode().as_bytes()),
            alloc::format!("{}{}4500", hex(id(2).as_bytes()), hex(id(3).as_bytes()))
        );
        assert_eq!(
            hex(&id(2).as_bytes()[..32]),
            "8d7a1aaa9314266b107e8d1d9c053f78e094a9868b21a2bc9c6e26ea1a32cbc7",
            "composite key generation from the seed [2; 32]"
        );
        assert_eq!(
            hex(Digest::of(&id(1), &d.encode()).as_slice()),
            "e97d3d72519bbbd98c022f4ec75b4e2822e45d9331bbc848ed7150bcd47c5f05"
        );
    }
}
