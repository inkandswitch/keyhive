//! Newtype around [ECDH] "sharing" public keys.
//!
//! [ECDH]: https://wikipedia.org/wiki/Elliptic-curve_Diffie%E2%80%93Hellman

use super::{
    context::Context,
    secret::{boxed, constant_time_eq},
    symmetric_key::SymmetricKey,
};
use alloc::{boxed::Box, vec::Vec};
use core::fmt;
#[cfg(feature = "std")]
use dupe::Dupe;
use keyhive_codec::{
    error::DecodeError,
    traits::{decode_exact, Decode, Encode, StreamDecode},
};
use tracing::instrument;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Newtype around [x25519_dalek::PublicKey].
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct ShareKey(x25519_dalek::PublicKey);

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for ShareKey {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(ShareSecretKey::arbitrary(u)?.share_key())
    }
}

impl ShareKey {
    #[instrument(skip_all)]
    pub fn generate<R: rand::CryptoRng>(csprng: &mut R) -> Self {
        Self(x25519_dalek::PublicKey::from(
            &x25519_dalek::EphemeralSecret::random_from_rng(csprng),
        ))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

#[cfg(feature = "std")]
impl Dupe for ShareKey {
    fn dupe(&self) -> Self {
        Self(self.0)
    }
}

impl fmt::LowerHex for ShareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::hex::bytes_as_hex(self.0.as_bytes().iter(), f)
    }
}

impl fmt::Display for ShareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self)
    }
}

impl fmt::Debug for ShareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl PartialOrd for ShareKey {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ShareKey {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.0.as_bytes().cmp(other.0.as_bytes())
    }
}

impl From<ShareKey> for x25519_dalek::PublicKey {
    fn from(key: ShareKey) -> Self {
        key.0
    }
}

impl From<x25519_dalek::PublicKey> for ShareKey {
    fn from(key: x25519_dalek::PublicKey) -> Self {
        ShareKey(key)
    }
}

/// An X25519 secret key, wiped when dropped.
///
/// Not `Copy`: a copy needs an explicit `clone`, and a clone is wiped too.
/// The bytes are in their own allocation, so moving a key, or a map of keys
/// growing, does not copy them. Equality takes constant time. It cannot be
/// printed: `Debug` is redacted, and there is no `Display`.
#[derive(Zeroize, ZeroizeOnDrop)]
#[cfg_attr(any(test, feature = "arbitrary"), derive(arbitrary::Arbitrary))]
pub struct ShareSecretKey(Box<[u8; 32]>);

impl ShareSecretKey {
    #[instrument(skip_all)]
    pub fn generate<R: rand::CryptoRng>(csprng: &mut R) -> Self {
        x25519_dalek::StaticSecret::random_from_rng(csprng).into()
    }

    pub fn share_key(&self) -> ShareKey {
        ShareKey(x25519_dalek::PublicKey::from(
            &x25519_dalek::StaticSecret::from(*self.0),
        ))
    }

    /// The secret's bytes, borrowed: a copy of them would not be wiped.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The symmetric key this secret's holder and `other`'s holder share for
    /// the purpose `context` names:
    ///
    /// ```text
    /// derive_key(context, X25519(self, other) ‖ low_pk ‖ high_pk)
    /// ```
    ///
    /// The two public keys are bound in, in byte order so both sides derive
    /// the same key, as HPKE binds its shared secret to them. Each purpose
    /// has its own context, so a key for one never opens what another sealed.
    #[instrument(skip_all)]
    pub fn derive_symmetric_key(&self, other: &ShareKey, context: Context) -> SymmetricKey {
        let shared = x25519_dalek::StaticSecret::from(*self.0).diffie_hellman(&other.0);
        let mine = self.share_key();
        let mut hasher = context.hasher();
        hasher.update(shared.as_bytes());
        hasher.update(mine.as_bytes().min(other.as_bytes()));
        hasher.update(mine.as_bytes().max(other.as_bytes()));
        hasher.finalize_key()
    }

    /// Use `bytes` as a secret key, as they are: any 32 bytes are one.
    ///
    /// Takes `bytes` by value, so the caller's array is a copy that is not
    /// wiped. To build a key from bytes the caller holds, prefer
    /// `From<&[u8; 32]>` or [`Self::try_from_slice`].
    pub fn force_from_bytes(bytes: [u8; 32]) -> Self {
        Self(Box::new(bytes))
    }

    /// Copy a secret key out of `bytes` with no copy on the way. Returns
    /// `None` unless `bytes` is 32 bytes long.
    pub fn try_from_slice(bytes: &[u8]) -> Option<Self> {
        <&[u8; 32]>::try_from(bytes).ok().map(Self::from)
    }
}

/// Copies `bytes` into the key's own allocation, with no copy on the stack.
impl From<&[u8; 32]> for ShareSecretKey {
    fn from(bytes: &[u8; 32]) -> Self {
        Self(boxed(bytes))
    }
}

/// Copies into a new allocation, so the copy is never on the stack.
impl Clone for ShareSecretKey {
    fn clone(&self) -> Self {
        Self(boxed(&self.0))
    }
}

impl PartialEq for ShareSecretKey {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl Eq for ShareSecretKey {}

impl From<ShareSecretKey> for x25519_dalek::StaticSecret {
    fn from(secret: ShareSecretKey) -> Self {
        x25519_dalek::StaticSecret::from(*secret.0)
    }
}

impl From<x25519_dalek::StaticSecret> for ShareSecretKey {
    fn from(secret: x25519_dalek::StaticSecret) -> Self {
        Self::from(secret.as_bytes())
    }
}

impl fmt::Debug for ShareSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShareSecretKey(SECRET)")
    }
}

/// A share key encodes as its 32-byte Montgomery u-coordinate in canonical
/// form: below p = 2^255 − 19, so the top bit is clear.
///
/// Decoding refuses two kinds of input, as
/// [`Identifier`](crate::identifier::Identifier) does for signing keys:
///
/// - _Other forms of a key._ X25519 accepts other byte strings for the same
///   key (RFC 7748 masks the top bit and reduces mod p). Refusing them gives
///   one key one encoding and one digest.
/// - _Small-order points._ A Diffie-Hellman exchange with one gives the same
///   shared secret whatever the other side's secret, so a key agreement
///   update to such a key would encrypt to a secret anyone can compute.
///
/// Keys from [`ShareKey::generate`] and [`ShareSecretKey::share_key`] are
/// canonical and of large order.
impl Encode for ShareKey {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

impl Decode for ShareKey {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

impl StreamDecode for ShareKey {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let (u, rest) = <[u8; 32]>::decode_next(bytes)?;
        if is_canonical_u(&u) && !has_small_order(&u) {
            Ok((ShareKey(x25519_dalek::PublicKey::from(u)), rest))
        } else {
            Err(DecodeError::InvalidField("share_key"))
        }
    }
}

/// The secret's 32 bytes. Every 32 bytes are a secret (X25519 clamps them
/// when it uses them), so decoding refuses only the wrong length.
///
/// `out` is not wiped and may reallocate, so this leaves copies of the secret.
/// To store secrets, write them with [`write_secret`](crate::secret::write_secret).
impl Encode for ShareSecretKey {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_slice());
    }
}

impl Decode for ShareSecretKey {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

impl StreamDecode for ShareSecretKey {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let (secret, rest) = bytes
            .split_first_chunk::<32>()
            .ok_or(DecodeError::UnexpectedEnd)?;
        Ok((ShareSecretKey::from(secret), rest))
    }
}

/// Whether little-endian `u` is below p = 2^255 − 19 (`ed ff … ff 7f`).
fn is_canonical_u(u: &[u8; 32]) -> bool {
    let top_clear = u[31] & 0x80 == 0;
    let at_least_p = u[31] == 0x7f && u[1..31].iter().all(|&b| b == 0xff) && u[0] >= 0xed;
    top_clear && !at_least_p
}

/// Whether `u` has order dividing 8, on the curve or its twist.
///
/// X25519 clamps every scalar to a multiple of 8, so such a point maps to the
/// identity, which encodes as zero, and no point of large order does.
fn has_small_order(u: &[u8; 32]) -> bool {
    x25519_dalek::x25519([1; 32], *u) == [0; 32]
}

// Fails to compile unless the key is marked `ZeroizeOnDrop` and has a
// destructor, which a `Copy` type cannot have. Its `Box` gives it one today;
// the check keeps that true if the bytes are ever held inline.
const _: () = assert!(core::mem::needs_drop::<ShareSecretKey>());
const _: fn() = || {
    fn wiped_on_drop<T: ZeroizeOnDrop>() {}
    wiped_on_drop::<ShareSecretKey>();
};

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    /// A u-coordinate near p, little-endian: `low` first, `top` last, 0xff
    /// between.
    fn near_p(low: u8, top: u8) -> [u8; 32] {
        let mut u = [0xff; 32];
        u[0] = low;
        u[31] = top;
        u
    }

    #[test]
    fn codec_laws() {
        keyhive_codec::laws::round_trip::<ShareKey>();
        keyhive_codec::laws::canonical_near::<ShareKey>();
        keyhive_codec::laws::stream::<ShareKey>();
        keyhive_codec::laws::round_trip::<ShareSecretKey>();
        keyhive_codec::laws::canonical_near::<ShareSecretKey>();
        keyhive_codec::laws::stream::<ShareSecretKey>();
    }

    /// Equality compares every byte: a secret key equals itself, and differs
    /// from the same key with any one bit flipped.
    #[test]
    fn secret_keys_are_equal_exactly_when_every_byte_is() {
        bolero::check!()
            .with_type::<([u8; 32], u8, u8)>()
            .for_each(|(bytes, at, bit)| {
                let mut flipped = *bytes;
                flipped[usize::from(*at) % 32] ^= 1 << (bit % 8);
                assert_eq!(ShareSecretKey::from(bytes), ShareSecretKey::from(bytes));
                assert_ne!(ShareSecretKey::from(bytes), ShareSecretKey::from(&flipped));
            });
    }

    /// A secret key is built from exactly 32 bytes, and holds those bytes. The
    /// fixed cases cover the lengths the generator rarely draws.
    #[test]
    fn a_secret_key_is_built_from_exactly_32_bytes() {
        assert_eq!(
            ShareSecretKey::try_from_slice(&[7; 32])
                .as_ref()
                .map(ShareSecretKey::as_slice),
            Some(&[7u8; 32][..])
        );
        assert!(ShareSecretKey::try_from_slice(&[7; 31]).is_none());
        assert!(ShareSecretKey::try_from_slice(&[7; 33]).is_none());
        bolero::check!().with_type::<Vec<u8>>().for_each(|bytes| {
            match ShareSecretKey::try_from_slice(bytes) {
                Some(sk) => assert_eq!(sk.as_slice(), bytes.as_slice()),
                None => assert_ne!(bytes.len(), 32),
            }
        });
    }

    #[test]
    fn accepts_keys_of_large_order() {
        let mut base = [0; 32];
        base[0] = 9;
        let generated = ShareKey::generate(&mut rand::rng()).to_bytes();
        for u in [base, generated] {
            assert_eq!(ShareKey::decode(&u).map(|k| k.to_bytes()), Ok(u));
        }
    }

    /// The eight small-order points of the curve, in Montgomery form (the
    /// identity is u = 0), and u = 1, of order 4.
    #[test]
    fn refuses_small_order_points() {
        use curve25519_dalek::constants::EIGHT_TORSION;
        let mut one = [0; 32];
        one[0] = 1;
        for u in EIGHT_TORSION
            .iter()
            .map(|p| p.to_montgomery().to_bytes())
            .chain([one])
        {
            assert_eq!(
                ShareKey::decode(&u),
                Err(DecodeError::InvalidField("share_key"))
            );
        }
    }

    /// The canonical range ends just below p: with the top byte at 0x7f, a
    /// u-coordinate is p or more only when every byte between is 0xff and
    /// the low byte is at least 0xed.
    #[test]
    fn canonical_u_ends_just_below_p() {
        assert!(is_canonical_u(&near_p(0xec, 0x7f)), "p - 1");
        assert!(!is_canonical_u(&near_p(0xed, 0x7f)), "p");
        assert!(!is_canonical_u(&near_p(0xff, 0x7f)), "p + 18");
        let mut between = near_p(0xff, 0x7f);
        between[1] = 0xfe;
        assert!(is_canonical_u(&between), "a byte between below 0xff");
        assert!(!is_canonical_u(&near_p(0x00, 0x80)), "the top bit set");
    }

    #[test]
    fn refuses_other_forms_of_a_key() {
        let mut high = [9; 32];
        high[31] |= 0x80;
        for u in [near_p(0xed, 0x7f), near_p(0xff, 0x7f), high, [0xff; 32]] {
            assert_eq!(
                ShareKey::decode(&u),
                Err(DecodeError::InvalidField("share_key"))
            );
        }
    }

    #[test]
    fn both_sides_of_an_exchange_derive_the_same_key() {
        bolero::check!()
            .with_generator(keyhive_codec::laws::arbitrary::<(
                ShareSecretKey,
                ShareSecretKey,
                ShareSecretKey,
            )>())
            .for_each(|(a, b, c)| {
                let ctx = Context::CGKA_NODE_SECRET_KEY;
                let key = a.derive_symmetric_key(&b.share_key(), ctx);
                assert_eq!(key, b.derive_symmetric_key(&a.share_key(), ctx));
                if c.share_key() != b.share_key() {
                    assert_ne!(key, a.derive_symmetric_key(&c.share_key(), ctx));
                }
            });
    }

    /// RFC 7748 §6.1's keys and shared secret `K`, then the derivation under
    /// each exchange context, checked with `b3sum --derive-key` over
    /// `K ‖ alice_pk ‖ bob_pk` (Alice's key sorts first).
    #[test]
    fn known_answer() {
        let hex = |s: &str| -> [u8; 32] {
            let bytes: alloc::vec::Vec<u8> = (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
                .collect();
            bytes.try_into().expect("32 bytes")
        };
        let alice = ShareSecretKey::force_from_bytes(hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let bob = ShareSecretKey::force_from_bytes(hex(
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
        ));
        assert_eq!(
            alice.share_key().to_bytes(),
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        assert_eq!(
            bob.share_key().to_bytes(),
            hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        );
        for (context, expected) in [
            (
                Context::CGKA_NODE_SECRET_KEY,
                "fd792fc2488de6c5cc641e80fbf9574f7dad399da74e3574ca646b0398776ebe",
            ),
            (
                Context::CGKA_INVITATION_KEY,
                "0cf68021a38b1e4098da3c1326a72a9b55711902ed9519e70ebe4620fa0cb90c",
            ),
        ] {
            let expected = SymmetricKey::from(hex(expected));
            assert_eq!(
                alice.derive_symmetric_key(&bob.share_key(), context),
                expected
            );
            assert_eq!(
                bob.derive_symmetric_key(&alice.share_key(), context),
                expected
            );
        }
    }
}
