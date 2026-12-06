//! BeeKEM's key encapsulation: [`MLKEM768-ECDH-P384`] share keys, their
//! secrets, and the ciphertexts that carry a shared secret from one to the
//! other.
//!
//! A [`ShareSecretKey`] is 32 secret bytes. It expands, under
//! [`Context::SHARE_KEY_SEED`], to the 64-byte ML-KEM-768 seed (FIPS 203
//! `d ‖ z`) and 72 bytes reduced to the P-384 scalar of the composite
//! decapsulation key it stands for, so secrets stay 32 bytes wherever they are
//! stored or sealed. Its [`ShareKey`] is the composite encapsulation key.
//!
//! A sender encapsulates to a share key and derives a [`SymmetricKey`] from
//! the shared secret ([`ShareKey::encapsulate_key`]); the holder of the
//! secret derives the same key from the ciphertext
//! ([`ShareSecretKey::decapsulate_key`]). Both bind the ciphertext and the
//! recipient's key into the derivation.
//!
//! [`MLKEM768-ECDH-P384`]: mlkem768_p384

use super::{
    context::Context,
    digest::Digest,
    secret::{boxed, constant_time_eq},
    signable::{Kind, Kinded},
    symmetric_key::SymmetricKey,
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::fmt;
#[cfg(feature = "std")]
use dupe::Dupe;
use keyhive_codec::{
    error::DecodeError,
    traits::{decode_exact, Decode, Encode, StreamDecode},
};
use mlkem768_p384::{Ciphertext, DecapsulationKey, EncapsulationKey, WIDE_SCALAR_LEN};
use tracing::instrument;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A composite `MLKEM768-ECDH-P384` encapsulation key: what a sender
/// encapsulates to.
///
/// Held behind an [`Arc`], so a clone is a reference count. Every
/// constructor checks both halves (FIPS 203's modulus check, and that the
/// P-384 point is on the curve), so a `ShareKey` always encapsulates.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShareKey(Arc<EncapsulationKey>);

impl ShareKey {
    /// Length of an encoded key: the 1184-byte ML-KEM-768 key, then the
    /// 97-byte uncompressed P-384 point.
    pub const LEN: usize = EncapsulationKey::LEN;

    /// Bytes shown by [`Debug`](fmt::Debug).
    const DEBUG_PREFIX: usize = 8;

    /// Bytes shown by [`Display`](fmt::Display).
    const DISPLAY_PREFIX: usize = 4;

    /// The share key of a fresh secret, which is then dropped.
    #[instrument(skip_all)]
    pub fn generate<R: rand::CryptoRng>(csprng: &mut R) -> Self {
        ShareSecretKey::generate(csprng).share_key()
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        self.0.as_bytes()
    }

    /// The key's name in sealed secrets: BLAKE3 over its encoding, under
    /// [`Kind::SHARE_KEY`].
    pub fn digest(&self) -> Digest<ShareKey> {
        Digest::of_bytes(self.as_bytes())
    }

    /// Encapsulate to this key and derive the key for `context` from the
    /// shared secret:
    ///
    /// ```text
    /// derive_key(context, shared_secret ‖ ciphertext ‖ digest(self))
    /// ```
    ///
    /// The encapsulation's randomness is hedged: it is derived from fresh
    /// bytes from `csprng`, from `hedge`, and from this key, so a weak RNG
    /// alone does not give the shared secret away. `hedge` should be a secret
    /// the sender holds, such as the secret being sealed.
    ///
    /// The holder of this key's secret derives the same key from the
    /// ciphertext with [`ShareSecretKey::decapsulate_key`].
    #[instrument(skip_all)]
    pub fn encapsulate_key<R: rand::CryptoRng>(
        &self,
        context: Context,
        hedge: &[u8],
        csprng: &mut R,
    ) -> (KemCiphertext, SymmetricKey) {
        let mut fresh = Zeroizing::new([0u8; 32]);
        csprng.fill_bytes(fresh.as_mut_slice());
        let mut coins = Zeroizing::new([0u8; EncapsulationKey::COINS_LEN]);
        Context::SHARE_KEY_ENCAPSULATION_COINS
            .hasher()
            .update(fresh.as_slice())
            .update(hedge)
            .update(self.digest().as_slice())
            .finalize_xof()
            .fill(coins.as_mut_slice());
        let (ciphertext, shared) = self.0.encapsulate_from_coins(&coins);
        let ciphertext = KemCiphertext(Arc::new(ciphertext));
        let key = kem_key(context, shared.as_bytes(), &ciphertext, &self.digest());
        (ciphertext, key)
    }
}

/// A share key is hashed to name it, never signed or sent on its own.
impl Kinded for ShareKey {
    const KIND: Kind = Kind::SHARE_KEY;
    const VERSION: u8 = 0;
}

#[cfg(feature = "std")]
impl Dupe for ShareKey {}

/// The whole key in hex; `{:#x}` prefixes `0x`.
impl fmt::LowerHex for ShareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::hex::bytes_as_hex(self.as_bytes().iter(), f)
    }
}

/// A prefix, like [`VerifyingKey`](crate::verifying_key::VerifyingKey)'s, so that
/// messages naming a key stay short. `{:x}` gives the whole key.
impl fmt::Display for ShareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.as_bytes()[..Self::DISPLAY_PREFIX] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…")
    }
}

/// A prefix, so that test output stays readable.
impl fmt::Debug for ShareKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShareKey(")?;
        for byte in &self.as_bytes()[..Self::DEBUG_PREFIX] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…)")
    }
}

/// A composite ciphertext (1185 bytes: the ML-KEM-768 ciphertext, then the
/// sender's ephemeral P-384 point), as sent.
///
/// Decoding checks that the point is on the curve, so a `KemCiphertext`
/// always decapsulates. A malformed ML-KEM half is not detected: ML-KEM
/// rejects implicitly, so it decapsulates to a key that opens nothing.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KemCiphertext(Arc<Ciphertext>);

impl KemCiphertext {
    /// Length of a ciphertext, in bytes.
    pub const LEN: usize = Ciphertext::LEN;

    /// Bytes shown by [`Debug`](fmt::Debug).
    const DEBUG_PREFIX: usize = 8;

    /// The ciphertext's bytes.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        self.0.as_bytes()
    }
}

#[cfg(feature = "std")]
impl Dupe for KemCiphertext {}

/// A prefix, so that test output stays readable.
impl fmt::Debug for KemCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KemCiphertext(")?;
        for byte in &self.as_bytes()[..Self::DEBUG_PREFIX] {
            write!(f, "{byte:02x}")?;
        }
        f.write_str("…)")
    }
}

/// A share key's 32-byte secret, wiped when dropped.
///
/// It stands for the composite decapsulation key it expands to under
/// [`Context::SHARE_KEY_SEED`]. Not `Copy`: a copy needs an explicit `clone`,
/// and a clone is wiped too. The bytes are in their own allocation, so moving
/// a key, or a map of keys growing, does not copy them. Equality takes
/// constant time. It cannot be printed: `Debug` is redacted, and there is no
/// `Display`.
#[derive(Zeroize, ZeroizeOnDrop)]
#[cfg_attr(any(test, feature = "arbitrary"), derive(arbitrary::Arbitrary))]
pub struct ShareSecretKey(Box<[u8; 32]>);

impl ShareSecretKey {
    /// Length of a secret, in bytes.
    pub const LEN: usize = 32;

    #[instrument(skip_all)]
    pub fn generate<R: rand::CryptoRng>(csprng: &mut R) -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        csprng.fill_bytes(bytes.as_mut_slice());
        Self::from(&*bytes)
    }

    /// The encapsulation key for this secret.
    pub fn share_key(&self) -> ShareKey {
        ShareKey(Arc::new(
            self.decapsulation_key().encapsulation_key().clone(),
        ))
    }

    /// The secret's bytes, borrowed: a copy of them would not be wiped.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Decapsulate `ciphertext` and derive the key for `context` that the
    /// sender derived with [`ShareKey::encapsulate_key`]. A ciphertext that
    /// was not made for this key gives a key that opens nothing.
    #[instrument(skip_all)]
    pub fn decapsulate_key(&self, ciphertext: &KemCiphertext, context: Context) -> SymmetricKey {
        let dk = self.decapsulation_key();
        let shared = dk
            .decapsulate(&ciphertext.0)
            .expect("a KemCiphertext's point was checked when it was made");
        let mine = ShareKey(Arc::new(dk.encapsulation_key().clone()));
        kem_key(context, shared.as_bytes(), ciphertext, &mine.digest())
    }

    /// A symmetric key for `context` from this secret alone, for whoever
    /// holds it: `derive_key(context, secret)`.
    pub fn derive_key(&self, context: Context) -> SymmetricKey {
        context.hasher().update(self.as_slice()).finalize_key()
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

    /// The decapsulation key this secret stands for.
    fn decapsulation_key(&self) -> DecapsulationKey {
        let mut seed = Zeroizing::new([0u8; DecapsulationKey::ML_KEM_SEED_LEN]);
        let mut wide = Zeroizing::new([0u8; WIDE_SCALAR_LEN]);
        let mut xof = Context::SHARE_KEY_SEED
            .hasher()
            .update(self.as_slice())
            .finalize_xof();
        xof.fill(seed.as_mut_slice());
        xof.fill(wide.as_mut_slice());
        DecapsulationKey::from_seeds(&seed, &wide)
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

impl fmt::Debug for ShareSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShareSecretKey(SECRET)")
    }
}

/// A share key encodes as its 1281 bytes. Decoding refuses an ML-KEM half
/// that fails FIPS 203's modulus check (a coefficient not below q) and a
/// P-384 half that is not an uncompressed point on the curve, so one key has
/// one encoding.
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
        let (raw, rest) = bytes
            .split_first_chunk::<{ ShareKey::LEN }>()
            .ok_or(DecodeError::UnexpectedEnd)?;
        EncapsulationKey::from_bytes(raw)
            .map(|key| (ShareKey(Arc::new(key)), rest))
            .map_err(|_| DecodeError::InvalidField("share_key"))
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for ShareKey {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(ShareSecretKey::arbitrary(u)?.share_key())
    }
}

/// A ciphertext encodes as its 1185 bytes. Decoding refuses a P-384 half
/// that is not an uncompressed point on the curve.
impl Encode for KemCiphertext {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.as_bytes());
    }
}

impl Decode for KemCiphertext {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

impl StreamDecode for KemCiphertext {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let (raw, rest) = bytes
            .split_first_chunk::<{ KemCiphertext::LEN }>()
            .ok_or(DecodeError::UnexpectedEnd)?;
        Ciphertext::try_from_bytes(*raw)
            .map(|ct| (KemCiphertext(Arc::new(ct)), rest))
            .map_err(|_| DecodeError::InvalidField("kem_ciphertext"))
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a> arbitrary::Arbitrary<'a> for KemCiphertext {
    /// An encapsulation to an arbitrary key, with arbitrary coins.
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let key = ShareKey::arbitrary(u)?;
        let coins: [u8; EncapsulationKey::COINS_LEN] = u.arbitrary()?;
        Ok(KemCiphertext(Arc::new(
            key.0.encapsulate_from_coins(&coins).0,
        )))
    }
}

/// The secret's 32 bytes. Every 32 bytes are a secret, so decoding refuses
/// only the wrong length.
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

/// `derive_key(context, shared ‖ ciphertext ‖ recipient)`: the key both ends
/// of an encapsulation derive.
fn kem_key(
    context: Context,
    shared: &[u8],
    ciphertext: &KemCiphertext,
    recipient: &Digest<ShareKey>,
) -> SymmetricKey {
    context
        .hasher()
        .update(shared)
        .update(ciphertext.as_bytes())
        .update(recipient.as_slice())
        .finalize_key()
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

    fn secret(n: u8) -> ShareSecretKey {
        ShareSecretKey::force_from_bytes([n; 32])
    }

    #[test]
    fn codec_laws() {
        keyhive_codec::laws::round_trip::<ShareKey>();
        keyhive_codec::laws::canonical_near::<ShareKey>();
        keyhive_codec::laws::stream::<ShareKey>();
        keyhive_codec::laws::round_trip::<KemCiphertext>();
        keyhive_codec::laws::stream::<KemCiphertext>();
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

    /// A secret key is built from exactly 32 bytes, and holds those bytes.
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
    }

    /// A secret always expands to the same key, and distinct secrets to
    /// distinct keys.
    #[test]
    fn a_secret_determines_its_share_key() {
        assert_eq!(secret(1).share_key(), secret(1).share_key());
        assert_ne!(secret(1).share_key(), secret(2).share_key());
        assert_eq!(
            ShareKey::decode(secret(1).share_key().as_bytes()),
            Ok(secret(1).share_key())
        );
    }

    /// `Display` is a short prefix, so messages naming a key stay readable;
    /// `{:x}` is the whole key.
    #[test]
    fn display_is_a_prefix_and_lower_hex_is_whole() {
        use alloc::{format, string::ToString};
        let pk = secret(1).share_key();
        assert_eq!(
            pk.to_string().chars().count(),
            2 * ShareKey::DISPLAY_PREFIX + 1
        );
        assert_eq!(format!("{pk:x}").len(), 2 * ShareKey::LEN);
    }

    /// An encoding with a coefficient at or above q is not a key.
    #[test]
    fn refuses_an_encoding_out_of_range() {
        // 12-bit coefficients packed little-endian: all ones is 4095 > q.
        let mut bytes = *secret(1).share_key().as_bytes();
        bytes[..3].copy_from_slice(&[0xff; 3]);
        assert_eq!(
            ShareKey::decode(&bytes),
            Err(DecodeError::InvalidField("share_key"))
        );
    }

    /// Both ends of an encapsulation derive the same key; another secret, or
    /// another context, derives a different one.
    #[test]
    fn both_ends_of_an_encapsulation_derive_the_same_key() {
        bolero::check!()
            .with_arbitrary::<(ShareSecretKey, ShareSecretKey)>()
            .for_each(|(a, b)| {
                let ctx = Context::CGKA_NODE_SECRET_KEY;
                let (ct, key) = a
                    .share_key()
                    .encapsulate_key(ctx, b"hedge", &mut rand::rng());
                assert_eq!(a.decapsulate_key(&ct, ctx), key);
                assert_ne!(a.decapsulate_key(&ct, Context::CGKA_INVITATION_KEY), key);
                if a != b {
                    assert_ne!(b.decapsulate_key(&ct, ctx), key);
                }
            });
    }

    /// A tampered ciphertext gives a different key, not an error.
    #[test]
    fn a_tampered_ciphertext_gives_another_key() {
        let ctx = Context::CGKA_NODE_SECRET_KEY;
        let (ct, key) = secret(1)
            .share_key()
            .encapsulate_key(ctx, b"hedge", &mut rand::rng());
        let mut bytes = *ct.as_bytes();
        bytes[0] ^= 1;
        let tampered = KemCiphertext::decode(&bytes).expect("the point is unchanged");
        assert_ne!(secret(1).decapsulate_key(&tampered, ctx), key);
    }

    /// A ciphertext or share key whose P-384 point is off the curve does not
    /// decode.
    #[test]
    fn refuses_a_point_off_the_curve() {
        let ctx = Context::CGKA_NODE_SECRET_KEY;
        let (ct, _) = secret(1)
            .share_key()
            .encapsulate_key(ctx, b"hedge", &mut rand::rng());
        let mut bytes = *ct.as_bytes();
        bytes[KemCiphertext::LEN - 1] ^= 1;
        assert_eq!(
            KemCiphertext::decode(&bytes),
            Err(DecodeError::InvalidField("kem_ciphertext"))
        );

        let mut bytes = *secret(1).share_key().as_bytes();
        bytes[ShareKey::LEN - 1] ^= 1;
        assert_eq!(
            ShareKey::decode(&bytes),
            Err(DecodeError::InvalidField("share_key"))
        );
    }

    /// The same fresh randomness with different hedges gives different
    /// encapsulations: the hedge reaches the coins.
    #[test]
    fn the_hedge_reaches_the_coins() {
        struct Constant;
        impl rand::TryRng for Constant {
            type Error = core::convert::Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(0)
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Ok(0)
            }
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
                dst.fill(0);
                Ok(())
            }
        }
        impl rand::TryCryptoRng for Constant {}

        let ctx = Context::CGKA_NODE_SECRET_KEY;
        let pk = secret(1).share_key();
        let (a, _) = pk.encapsulate_key(ctx, b"one", &mut rand::rand_core::UnwrapErr(Constant));
        let (b, _) = pk.encapsulate_key(ctx, b"two", &mut rand::rand_core::UnwrapErr(Constant));
        let (c, _) = pk.encapsulate_key(ctx, b"one", &mut rand::rand_core::UnwrapErr(Constant));
        assert_ne!(a, b);
        assert_eq!(a, c);
    }

    /// The key a secret derives for itself depends on the secret and the
    /// context, and never equals an encapsulated key.
    #[test]
    fn a_secret_derives_its_own_key() {
        let ctx = Context::CGKA_CHILD_SECRET_KEY;
        assert_eq!(secret(1).derive_key(ctx), secret(1).derive_key(ctx));
        assert_ne!(secret(1).derive_key(ctx), secret(2).derive_key(ctx));
        assert_ne!(
            secret(1).derive_key(ctx),
            secret(1).derive_key(Context::CGKA_NODE_SECRET_KEY)
        );
    }
}
