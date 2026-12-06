//! `MLKEM768-ECDH-P384`: the composite of ML-KEM-768 and ECDH over P-384
//! from [draft-ietf-lamps-pq-composite-kem-24] (`id-MLKEM768-ECDH-P384-SHA3-256`).
//!
//! A sender encapsulates to both halves. The shared secret is
//!
//! ```text
//! ss = SHA3-256(mlkem_ss ‖ ecdh_ss ‖ ecdh_ct ‖ ecdh_pk ‖ "MLKEM768-P384")
//! ```
//!
//! which stays secret while either ML-KEM-768 or P-384 does. The ECDH half is
//! ECDH promoted to a KEM: the sender's fresh public key is its ciphertext,
//! and the shared secret is the x-coordinate of the shared point.
//!
//! Wire formats follow the draft, with no length prefixes:
//!
//! | Item | Layout | Bytes |
//! |---|---|---|
//! | [`EncapsulationKey`] | `mlkem_ek ‖ p384_point` | 1184 + 97 |
//! | [`Ciphertext`] | `mlkem_ct ‖ p384_point` | 1088 + 97 |
//! | [`SharedSecret`] | SHA3-256 output | 32 |
//!
//! P-384 points are uncompressed SEC1 (`0x04 ‖ x ‖ y`), and every point read
//! from outside is checked to lie on the curve.
//!
//! [`DecapsulationKey`] holds both secret keys in memory and is wiped when
//! dropped. With the `webcrypto` feature on `wasm32`,
//! `webcrypto::WebCryptoDecapsulationKey` holds them as non-extractable
//! WebCrypto keys instead; the two decapsulate each other's ciphertexts.
//!
//! ```
//! use mlkem768_p384::DecapsulationKey;
//!
//! let mut rng = rand::rng();
//! let recipient = DecapsulationKey::generate(&mut rng);
//! let (ciphertext, sent) = recipient.encapsulation_key().encapsulate(&mut rng);
//! let received = recipient.decapsulate(&ciphertext).expect("a fresh ciphertext is well formed");
//! assert_eq!(sent, received);
//! ```
//!
//! [draft-ietf-lamps-pq-composite-kem-24]: https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/24/

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "std")]
extern crate std;

#[cfg(all(feature = "webcrypto", target_arch = "wasm32"))]
pub mod webcrypto;

#[cfg(test)]
mod costs;
#[cfg(test)]
mod test_vectors;

use core::fmt;
use ml_kem::{
    ml_kem_768::{self, Ciphertext as MlKemCiphertext},
    Decapsulate, KeyExport, Seed, B32,
};
use p384::{
    elliptic_curve::{
        array::{typenum::U72, Array},
        ops::Reduce,
        sec1::ToSec1Point,
    },
    NonZeroScalar, PublicKey, Scalar, SecretKey,
};
use sha3::{Digest as _, Sha3_256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The domain-separation label the draft assigns to this composite.
pub const LABEL: &[u8] = b"MLKEM768-P384";

/// Length of an ML-KEM-768 encapsulation key.
const MLKEM_EK_LEN: usize = 1184;

/// Length of an ML-KEM-768 ciphertext.
const MLKEM_CT_LEN: usize = 1088;

/// Length of an uncompressed SEC1 P-384 point.
const POINT_LEN: usize = 97;

/// Length of the ECDH shared secret (the shared point's x-coordinate).
const ECDH_SS_LEN: usize = 48;

/// Bytes of uniform input reduced to a P-384 scalar: RFC 9380's `L` for
/// P-384, which makes the reduction's bias negligible (2⁻¹⁹²).
pub const WIDE_SCALAR_LEN: usize = 72;

/// A composite encapsulation key: what a sender encapsulates to.
///
/// Every constructor checks both halves: FIPS 203's modulus check on the
/// ML-KEM key, and that the P-384 point is on the curve. So an
/// `EncapsulationKey` always encapsulates, and each key has one encoding.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EncapsulationKey([u8; Self::LEN]);

impl EncapsulationKey {
    /// Length of an encoded key: `mlkem_ek ‖ p384_point`.
    pub const LEN: usize = MLKEM_EK_LEN + POINT_LEN;

    /// Bytes of uniform randomness one encapsulation consumes: 32 for
    /// ML-KEM's message `m`, then [`WIDE_SCALAR_LEN`] for the ephemeral P-384
    /// scalar.
    pub const COINS_LEN: usize = 32 + WIDE_SCALAR_LEN;

    /// Check and wrap an encoded key.
    ///
    /// # Errors
    ///
    /// [`InvalidKey`] if the ML-KEM half fails FIPS 203's modulus check, or
    /// the P-384 half is not an uncompressed point on the curve.
    pub fn from_bytes(bytes: &[u8; Self::LEN]) -> Result<Self, InvalidKey> {
        let (mlkem, point) = split_key(bytes);
        ml_kem_768::EncapsulationKey::new(mlkem.into()).map_err(|_| InvalidKey)?;
        parse_point(point).ok_or(InvalidKey)?;
        Ok(Self(*bytes))
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// Encapsulate to this key with randomness from `rng`.
    pub fn encapsulate<R: rand::CryptoRng + ?Sized>(
        &self,
        rng: &mut R,
    ) -> (Ciphertext, SharedSecret) {
        let mut coins = Zeroizing::new([0u8; Self::COINS_LEN]);
        rng.fill_bytes(coins.as_mut_slice());
        self.encapsulate_from_coins(&coins)
    }

    /// Encapsulate to this key with the given randomness: the first 32 bytes
    /// are ML-KEM's message `m`, the rest are reduced to the ephemeral P-384
    /// scalar.
    ///
    /// <div class="warning">
    ///
    /// `coins` must be uniformly random and never reused. Reused coins give
    /// the same shared secret twice. To hedge against a weak RNG, derive the
    /// coins from fresh randomness _and_ a secret the caller holds.
    ///
    /// </div>
    pub fn encapsulate_from_coins(
        &self,
        coins: &[u8; Self::COINS_LEN],
    ) -> (Ciphertext, SharedSecret) {
        let (m, wide) = coins.split_at(32);
        let m = B32::try_from(m).expect("the split leaves exactly 32 bytes");
        let wide: &[u8; WIDE_SCALAR_LEN] = wide.try_into().expect("the split leaves the rest");

        let (mlkem_ct, mlkem_ss) = self.ml_kem().encapsulate_deterministic(&m);
        let mlkem_ss = Zeroizing::new(mlkem_ss);

        let ephemeral = secret_from_wide(wide);
        let ecdh_ct = encode_point(&ephemeral.public_key());
        let ecdh_ss = ephemeral.diffie_hellman(&self.p384());

        let mut ciphertext = [0u8; Ciphertext::LEN];
        ciphertext[..MLKEM_CT_LEN].copy_from_slice(mlkem_ct.as_ref());
        ciphertext[MLKEM_CT_LEN..].copy_from_slice(&ecdh_ct);

        let ss = combine(
            mlkem_ss.as_ref(),
            ecdh_ss.raw_secret_bytes().as_ref(),
            &ecdh_ct,
            self.p384_bytes(),
        );
        (Ciphertext(ciphertext), ss)
    }

    /// The P-384 half's encoding.
    pub fn p384_bytes(&self) -> &[u8; POINT_LEN] {
        split_key(&self.0).1
    }

    /// The ML-KEM half's encoding.
    pub fn ml_kem_bytes(&self) -> &[u8; MLKEM_EK_LEN] {
        split_key(&self.0).0
    }

    fn ml_kem(&self) -> ml_kem_768::EncapsulationKey {
        ml_kem_768::EncapsulationKey::new(self.ml_kem_bytes().into())
            .expect("the ML-KEM half was checked at construction")
    }

    fn p384(&self) -> PublicKey {
        parse_point(self.p384_bytes()).expect("the P-384 half was checked at construction")
    }
}

impl TryFrom<&[u8]> for EncapsulationKey {
    type Error = InvalidKey;

    fn try_from(bytes: &[u8]) -> Result<Self, InvalidKey> {
        <&[u8; Self::LEN]>::try_from(bytes)
            .map_err(|_| InvalidKey)
            .and_then(Self::from_bytes)
    }
}

/// A prefix, so that test output stays readable.
impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncapsulationKey(")?;
        self.0[..8].iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str("…)")
    }
}

/// A composite ciphertext, as sent: `mlkem_ct ‖ p384_point`.
///
/// Any bytes of the right length make a `Ciphertext`. Decapsulation refuses
/// one whose P-384 half is not a point on the curve; a malformed ML-KEM half
/// yields a shared secret that opens nothing (ML-KEM rejects implicitly).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ciphertext([u8; Self::LEN]);

impl Ciphertext {
    /// Length of a ciphertext.
    pub const LEN: usize = MLKEM_CT_LEN + POINT_LEN;

    /// Wrap ciphertext bytes. Nothing is checked until decapsulation.
    pub fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Wrap ciphertext bytes whose P-384 half is an uncompressed point on the
    /// curve: decapsulating the result cannot fail.
    ///
    /// # Errors
    ///
    /// [`InvalidCiphertext`] if the point is not on the curve.
    pub fn try_from_bytes(bytes: [u8; Self::LEN]) -> Result<Self, InvalidCiphertext> {
        parse_point(split_ciphertext(&bytes).1).ok_or(InvalidCiphertext)?;
        Ok(Self(bytes))
    }

    /// The ciphertext's bytes.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The ML-KEM half.
    pub fn ml_kem_bytes(&self) -> &[u8; MLKEM_CT_LEN] {
        split_ciphertext(&self.0).0
    }

    /// The P-384 half: the sender's ephemeral public key.
    pub fn p384_bytes(&self) -> &[u8; POINT_LEN] {
        split_ciphertext(&self.0).1
    }
}

/// A prefix, so that test output stays readable.
impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ciphertext(")?;
        self.0[..8].iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str("…)")
    }
}

/// The 32-byte shared secret both ends derive. Wiped when dropped; equality
/// takes constant time; `Debug` is redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    /// The secret's bytes, borrowed: a copy of them would not be wiped.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(other.0.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

impl Eq for SharedSecret {}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(SECRET)")
    }
}

/// A composite decapsulation key, held in memory and wiped when dropped.
pub struct DecapsulationKey {
    ml_kem: ml_kem_768::DecapsulationKey,
    p384: SecretKey,
    encapsulation_key: EncapsulationKey,
}

impl DecapsulationKey {
    /// Length of the ML-KEM-768 seed (FIPS 203 `d ‖ z`).
    pub const ML_KEM_SEED_LEN: usize = 64;

    /// Length of an encoded P-384 secret scalar (big-endian).
    pub const P384_SECRET_LEN: usize = 48;

    /// A fresh key from `rng`.
    pub fn generate<R: rand::CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; Self::ML_KEM_SEED_LEN]);
        let mut wide = Zeroizing::new([0u8; WIDE_SCALAR_LEN]);
        rng.fill_bytes(seed.as_mut_slice());
        rng.fill_bytes(wide.as_mut_slice());
        Self::from_seeds(&seed, &wide)
    }

    /// The key for an ML-KEM seed and [`WIDE_SCALAR_LEN`] uniform bytes,
    /// reduced to the P-384 scalar. The same inputs always give the same key,
    /// which lets a caller expand one secret into both halves.
    pub fn from_seeds(ml_kem_seed: &[u8; 64], p384_wide: &[u8; WIDE_SCALAR_LEN]) -> Self {
        Self::from_secret_keys(ml_kem_seed, secret_from_wide(p384_wide))
    }

    /// The key for an ML-KEM seed and a P-384 secret scalar, the draft's
    /// private-key form.
    ///
    /// # Errors
    ///
    /// [`InvalidKey`] if the scalar is zero or not below the group order.
    pub fn from_parts(
        ml_kem_seed: &[u8; 64],
        p384_secret: &[u8; Self::P384_SECRET_LEN],
    ) -> Result<Self, InvalidKey> {
        let p384 = SecretKey::from_slice(p384_secret).map_err(|_| InvalidKey)?;
        Ok(Self::from_secret_keys(ml_kem_seed, p384))
    }

    /// The key senders encapsulate to.
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.encapsulation_key
    }

    /// Recover the shared secret from a ciphertext made for this key.
    ///
    /// # Errors
    ///
    /// [`InvalidCiphertext`] if the P-384 half is not an uncompressed point on
    /// the curve. A ciphertext made for another key decapsulates to an
    /// unrelated secret rather than failing.
    pub fn decapsulate(&self, ciphertext: &Ciphertext) -> Result<SharedSecret, InvalidCiphertext> {
        let ephemeral = parse_point(ciphertext.p384_bytes()).ok_or(InvalidCiphertext)?;
        let mlkem_ct = MlKemCiphertext::from(*ciphertext.ml_kem_bytes());
        let mlkem_ss = Zeroizing::new(self.ml_kem.decapsulate(&mlkem_ct));
        let ecdh_ss = self.p384.diffie_hellman(&ephemeral);
        Ok(combine(
            mlkem_ss.as_ref(),
            ecdh_ss.raw_secret_bytes().as_ref(),
            ciphertext.p384_bytes(),
            self.encapsulation_key.p384_bytes(),
        ))
    }

    fn from_secret_keys(ml_kem_seed: &[u8; 64], p384: SecretKey) -> Self {
        // `from_seed` takes the seed by value: that copy is not wiped.
        let ml_kem = ml_kem_768::DecapsulationKey::from_seed(Seed::from(*ml_kem_seed));
        let mut encoded = [0u8; EncapsulationKey::LEN];
        encoded[..MLKEM_EK_LEN].copy_from_slice(ml_kem.encapsulation_key().to_bytes().as_ref());
        encoded[MLKEM_EK_LEN..].copy_from_slice(&encode_point(&p384.public_key()));
        Self {
            ml_kem,
            p384,
            encapsulation_key: EncapsulationKey(encoded),
        }
    }
}

/// The encapsulation key; the secrets are redacted.
impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecapsulationKey")
            .field("encapsulation_key", &self.encapsulation_key)
            .finish_non_exhaustive()
    }
}

/// An encoded key that is not a key of this composite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not an MLKEM768-ECDH-P384 key")]
pub struct InvalidKey;

/// A ciphertext whose P-384 half is not a point on the curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the ciphertext's P-384 point is not on the curve")]
pub struct InvalidCiphertext;

/// The draft's KEM combiner (Section 3.4).
fn combine(
    mlkem_ss: &[u8],
    ecdh_ss: &[u8],
    ecdh_ct: &[u8; POINT_LEN],
    ecdh_pk: &[u8; POINT_LEN],
) -> SharedSecret {
    debug_assert_eq!(mlkem_ss.len(), 32);
    debug_assert_eq!(ecdh_ss.len(), ECDH_SS_LEN);
    let digest = Sha3_256::new()
        .chain_update(mlkem_ss)
        .chain_update(ecdh_ss)
        .chain_update(ecdh_ct)
        .chain_update(ecdh_pk)
        .chain_update(LABEL)
        .finalize();
    let mut ss = [0u8; 32];
    ss.copy_from_slice(&digest);
    SharedSecret(ss)
}

/// A P-384 secret key from uniform bytes, by RFC 9380's wide reduction.
fn secret_from_wide(wide: &[u8; WIDE_SCALAR_LEN]) -> SecretKey {
    let wide = Zeroizing::new(Array::<u8, U72>::from(*wide));
    let scalar = <Scalar as Reduce<Array<u8, U72>>>::reduce(&wide);
    let scalar = Option::<NonZeroScalar>::from(NonZeroScalar::new(scalar))
        .expect("a uniform 72-byte input reduces to zero with probability 2⁻³⁸⁴");
    SecretKey::from(scalar)
}

/// An uncompressed SEC1 point on P-384, or `None`.
fn parse_point(bytes: &[u8; POINT_LEN]) -> Option<PublicKey> {
    (bytes[0] == 0x04)
        .then(|| PublicKey::from_sec1_bytes(bytes).ok())
        .flatten()
}

fn encode_point(key: &PublicKey) -> [u8; POINT_LEN] {
    key.to_sec1_point(false)
        .as_bytes()
        .try_into()
        .expect("an uncompressed P-384 point is 97 bytes")
}

fn split_key(bytes: &[u8; EncapsulationKey::LEN]) -> (&[u8; MLKEM_EK_LEN], &[u8; POINT_LEN]) {
    let (mlkem, point) = bytes.split_at(MLKEM_EK_LEN);
    (
        mlkem.try_into().expect("the split leaves the ML-KEM key"),
        point.try_into().expect("the split leaves the point"),
    )
}

fn split_ciphertext(bytes: &[u8; Ciphertext::LEN]) -> (&[u8; MLKEM_CT_LEN], &[u8; POINT_LEN]) {
    let (mlkem, point) = bytes.split_at(MLKEM_CT_LEN);
    (
        mlkem
            .try_into()
            .expect("the split leaves the ML-KEM ciphertext"),
        point.try_into().expect("the split leaves the point"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::vec::Vec;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("test vectors are hex"))
            .collect()
    }

    /// The draft's private key: the ML-KEM seed, then an RFC 5915
    /// `ECPrivateKey` (`30 3e 02 01 01 04 30 <scalar> a0 07 <curve OID>`).
    fn vector_key() -> DecapsulationKey {
        let dk = hex(test_vectors::DK);
        let seed: &[u8; 64] = dk[..64].try_into().expect("64-byte seed");
        assert_eq!(&dk[64..71], &[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
        let scalar: &[u8; 48] = dk[71..119].try_into().expect("48-byte scalar");
        DecapsulationKey::from_parts(seed, scalar).expect("the vector's key is valid")
    }

    #[test]
    fn the_vector_key_has_the_vector_encapsulation_key() {
        assert_eq!(
            vector_key().encapsulation_key().as_bytes().as_slice(),
            hex(test_vectors::EK)
        );
        assert!(EncapsulationKey::try_from(hex(test_vectors::EK).as_slice()).is_ok());
    }

    #[test]
    fn the_vector_ciphertext_decapsulates_to_the_vector_secret() {
        let c: [u8; Ciphertext::LEN] = hex(test_vectors::C).try_into().expect("ciphertext length");
        let ss = vector_key()
            .decapsulate(&Ciphertext::from_bytes(c))
            .expect("the vector's ciphertext is well formed");
        assert_eq!(ss.as_bytes().as_slice(), hex(test_vectors::K));
    }

    #[test]
    fn sizes_match_the_draft() {
        assert_eq!(EncapsulationKey::LEN, 1281);
        assert_eq!(Ciphertext::LEN, 1185);
        assert_eq!(LABEL, b"MLKEM768-P384");
    }

    /// Both ends agree; another key, or a tampered half, does not.
    #[test]
    #[cfg(not(target_arch = "wasm32"))]
    fn both_ends_agree_and_others_do_not() {
        bolero::check!()
            .with_type::<([u8; 64], [u8; 72], [u8; 64], [u8; 72], u16)>()
            .for_each(|(seed_a, wide_a, seed_b, wide_b, at)| {
                let a = DecapsulationKey::from_seeds(seed_a, wide_a);
                let b = DecapsulationKey::from_seeds(seed_b, wide_b);
                let (ct, ss) = a.encapsulation_key().encapsulate(&mut rand::rng());
                assert_eq!(a.decapsulate(&ct), Ok(ss.clone()));
                if a.encapsulation_key() != b.encapsulation_key() {
                    assert_ne!(b.decapsulate(&ct), Ok(ss.clone()));
                }

                // Flip a bit in the ML-KEM half: implicit rejection.
                let mut bytes = *ct.as_bytes();
                bytes[usize::from(*at) % MLKEM_CT_LEN] ^= 1;
                assert_ne!(
                    a.decapsulate(&Ciphertext::from_bytes(bytes)),
                    Ok(ss.clone())
                );
            });
    }

    #[test]
    fn a_tampered_p384_half_gives_another_secret_or_is_refused() {
        let key = DecapsulationKey::generate(&mut rand::rng());
        let (ct, ss) = key.encapsulation_key().encapsulate(&mut rand::rng());
        for at in MLKEM_CT_LEN..Ciphertext::LEN {
            let mut bytes = *ct.as_bytes();
            bytes[at] ^= 1;
            assert_ne!(
                key.decapsulate(&Ciphertext::from_bytes(bytes)),
                Ok(ss.clone())
            );
        }
    }

    #[test]
    fn the_same_coins_give_the_same_encapsulation() {
        let key = DecapsulationKey::generate(&mut rand::rng());
        let coins = [7u8; EncapsulationKey::COINS_LEN];
        let (ct1, ss1) = key.encapsulation_key().encapsulate_from_coins(&coins);
        let (ct2, ss2) = key.encapsulation_key().encapsulate_from_coins(&coins);
        assert_eq!((ct1.clone(), ss1.clone()), (ct2, ss2));
        assert_eq!(key.decapsulate(&ct1), Ok(ss1));
    }

    #[test]
    fn points_off_the_curve_are_refused() {
        let key = DecapsulationKey::generate(&mut rand::rng());
        let (ct, _) = key.encapsulation_key().encapsulate(&mut rand::rng());

        // y + 1 is off the curve.
        let mut off = *ct.as_bytes();
        off[Ciphertext::LEN - 1] ^= 1;
        assert_eq!(
            key.decapsulate(&Ciphertext::from_bytes(off)),
            Err(InvalidCiphertext)
        );

        // A compressed or hybrid tag, or an all-zero point, is refused.
        for tag in [0x00, 0x02, 0x03, 0x06, 0x07] {
            let mut bytes = *ct.as_bytes();
            bytes[MLKEM_CT_LEN] = tag;
            assert_eq!(
                key.decapsulate(&Ciphertext::from_bytes(bytes)),
                Err(InvalidCiphertext)
            );
        }
        let mut zero = *ct.as_bytes();
        zero[MLKEM_CT_LEN..].fill(0);
        assert_eq!(
            key.decapsulate(&Ciphertext::from_bytes(zero)),
            Err(InvalidCiphertext)
        );

        let mut ek = *key.encapsulation_key().as_bytes();
        ek[EncapsulationKey::LEN - 1] ^= 1;
        assert_eq!(EncapsulationKey::from_bytes(&ek), Err(InvalidKey));
    }

    #[test]
    fn an_ml_kem_key_out_of_range_is_refused() {
        let key = DecapsulationKey::generate(&mut rand::rng());
        let mut ek = *key.encapsulation_key().as_bytes();
        ek[..3].copy_from_slice(&[0xff; 3]);
        assert_eq!(EncapsulationKey::from_bytes(&ek), Err(InvalidKey));
    }

    #[test]
    fn a_zero_or_too_large_scalar_is_refused() {
        assert!(DecapsulationKey::from_parts(&[0; 64], &[0; 48]).is_err());
        assert!(DecapsulationKey::from_parts(&[0; 64], &[0xff; 48]).is_err());
    }

    #[test]
    fn secrets_do_not_print() {
        use alloc::format;
        let key = DecapsulationKey::generate(&mut rand::rng());
        let (_, ss) = key.encapsulation_key().encapsulate(&mut rand::rng());
        assert_eq!(format!("{ss:?}"), "SharedSecret(SECRET)");
        assert!(!format!("{key:?}").contains("p384"));
    }
}
