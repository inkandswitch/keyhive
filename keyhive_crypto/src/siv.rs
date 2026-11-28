//! XChaCha20-Poly1305 with a synthetic nonce: derived from what a ciphertext
//! authenticates rather than drawn at random, and checked after decryption.
//!
//! A replica that recomputes the nonce from the decrypted plaintext, and finds
//! the one it was given, knows the ciphertext is committed to this key:
//! XChaCha20-Poly1305 alone is not key-committing. Content chunks and sealed
//! blobs both use [`Siv`], each under its own [`Domain`], so one proof of the
//! construction covers both (`formal/hax/`). See `design/ciphersuite.md`.
//!
//! ```text
//! enc_key   = derive_key(domain.encryption, key)
//! nonce_key = derive_key(domain.nonce, key)
//! nonce     = BLAKE3_keyed(nonce_key, aad_len:u64 ‖ aad ‖ plaintext)[0..24]
//! ```

// With `hax`, the primitives' bodies are ProVerif, so what they use is unused.
#![cfg_attr(feature = "hax", allow(unused_imports))]

use crate::{context::Context, secret::ZeroizingHasher, symmetric_key::SymmetricKey};
use alloc::vec::Vec;
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

/// The length of a synthetic nonce, which is XChaCha20's.
pub const NONCE_LEN: usize = 24;

/// The length of a Poly1305 tag, which every ciphertext ends with.
pub const TAG_LEN: usize = 16;

/// The AEAD and nonce subkeys of one key, for one [`Domain`].
///
/// To `cargo hax`, [`Siv::new`], `nonce`, `encrypt`, `decrypt` and
/// `nonces_match` are primitives: their bodies are replaced by symbols of
/// `formal/hax/keyhive.pvl`, in which a `Siv` is the pair of the key and
/// domain it was derived from. [`Siv::seal`] and [`Siv::open`] are extracted
/// as they are.
pub struct Siv {
    aead: XChaCha20Poly1305,
    nonce_key: Zeroizing<[u8; 32]>,
}

impl Siv {
    /// Derive both subkeys of `key` for `domain`.
    #[cfg_attr(feature = "hax", hax_lib::proverif::replace_body("(key, domain)"))]
    pub fn new(key: &SymmetricKey, domain: Domain) -> Self {
        // The cipher keeps, and wipes, its own copy of the key.
        let enc_key = domain.encryption.derive_key(key.as_slice());
        Siv {
            aead: XChaCha20Poly1305::new((&*enc_key).into()),
            nonce_key: domain.nonce.derive_key(key.as_slice()),
        }
    }

    /// Seal `plaintext`: its synthetic nonce, then its ciphertext and tag.
    /// `aad` is authenticated: it is the AEAD's associated data, and feeds the
    /// nonce. [`Siv::open`] needs the same bytes.
    pub fn seal(
        &self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<([u8; NONCE_LEN], Vec<u8>), chacha20poly1305::Error> {
        let nonce = self.nonce(aad, plaintext);
        let ciphertext = self.encrypt(&nonce, aad, plaintext)?;
        Ok((nonce, ciphertext))
    }

    /// Open what [`Siv::seal`] sealed. It must authenticate, and `nonce` must
    /// be the synthetic nonce of what it decrypts to: the check is what
    /// commits a ciphertext to one key, since the AEAD alone does not. The
    /// plaintext is wiped when dropped, as it is when refused.
    pub fn open(
        &self,
        aad: &[u8],
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, OpenError> {
        let plaintext = self.decrypt(nonce, aad, ciphertext)?;
        if nonces_match(&self.nonce(aad, &plaintext), nonce) {
            Ok(plaintext)
        } else {
            Err(OpenError::NonceMismatch)
        }
    }

    /// Keyed BLAKE3 over `aad_len:u64 ‖ aad ‖ plaintext`: the length prefix
    /// keeps where the associated data ends from moving into the plaintext.
    #[cfg_attr(
        feature = "hax",
        hax_lib::proverif::replace_body("ks_mac(ks_kdf_nonce(self), (aad, plaintext))")
    )]
    fn nonce(&self, aad: &[u8], plaintext: &[u8]) -> [u8; NONCE_LEN] {
        let aad_len = u64::try_from(aad.len()).expect("a slice's length fits in a u64");
        // Boxed, so what it buffers (which can be plaintext) is never moved,
        // and wiped when dropped; see `ZeroizingHasher` for what this does
        // not reach.
        let mut hasher = ZeroizingHasher::new(blake3::Hasher::new_keyed(&self.nonce_key));
        hasher.update(&aad_len.to_be_bytes());
        hasher.update(aad);
        hasher.update(plaintext);
        // BLAKE3's 32-byte output is its XOF's first 32 bytes. Not filled
        // from the XOF into a `[0; NONCE_LEN]` buffer, which CodeQL reports
        // as a hard-coded nonce.
        let hash = Zeroizing::new(hasher.finalize());
        *hash
            .as_bytes()
            .first_chunk()
            .expect("a nonce is shorter than a BLAKE3 hash")
    }

    #[cfg_attr(
        feature = "hax",
        hax_lib::proverif::replace_body("ks_aead_enc(ks_kdf_enc(self), nonce, aad, plaintext)")
    )]
    fn encrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, chacha20poly1305::Error> {
        // Wiped when dropped, so a plaintext that fails to encrypt leaves
        // nothing behind, and sized for the tag, so appending it does not
        // reallocate.
        let mut buf = Zeroizing::new(Vec::with_capacity(plaintext.len() + TAG_LEN));
        buf.extend_from_slice(plaintext);
        self.aead
            .encrypt_in_place(&XNonce::from(*nonce), aad, &mut *buf)?;
        Ok(core::mem::take(&mut *buf))
    }

    /// Decrypt, wiped when dropped. Does not check the nonce: see
    /// [`Siv::open`].
    #[cfg_attr(
        feature = "hax",
        hax_lib::proverif::replace_body("ks_aead_dec(ks_kdf_enc(self), nonce, ciphertext, aad)")
    )]
    fn decrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, chacha20poly1305::Error> {
        let mut buf = Zeroizing::new(ciphertext.to_vec());
        self.aead
            .decrypt_in_place(&XNonce::from(*nonce), aad, &mut *buf)?;
        Ok(buf)
    }
}

/// The two contexts a [`Siv`]'s subkeys are derived under. Each construction
/// has its own, so a nonce or ciphertext of one is never valid in another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Domain {
    encryption: Context,
    nonce: Context,
}

impl Domain {
    /// A block's content chunks, under its application key.
    pub const CONTENT: Self = Domain {
        encryption: Context::CONTENT_ENCRYPTION_KEY,
        nonce: Context::CONTENT_NONCE_KEY,
    };

    /// [`SymmetricKey::try_seal`].
    pub const SEAL: Self = Domain {
        encryption: Context::SEAL_ENCRYPTION_KEY,
        nonce: Context::SEAL_NONCE_KEY,
    };
}

/// Why [`Siv::open`] refused a ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// It does not authenticate: the wrong key or associated data, or the
    /// ciphertext was changed.
    #[error("does not decrypt: wrong key or associated data, or altered")]
    Decryption,

    /// It authenticates, but its nonce is not the synthetic nonce of what it
    /// decrypts to, so it may have been built to decrypt under another key.
    #[error("the nonce does not match the plaintext")]
    NonceMismatch,
}

/// `chacha20poly1305::Error` contains no details, and is an `Error` only with
/// `std`, so it is not kept as a source.
impl From<chacha20poly1305::Error> for OpenError {
    fn from(_: chacha20poly1305::Error) -> Self {
        OpenError::Decryption
    }
}

/// Whether two nonces are equal, comparing every byte whatever the first
/// difference, so the time taken does not tell where they differ.
#[cfg_attr(
    feature = "hax",
    hax_lib::proverif::replace_body("if expected = received then True else False")
)]
fn nonces_match(expected: &[u8; NONCE_LEN], received: &[u8; NONCE_LEN]) -> bool {
    expected
        .iter()
        .zip(received)
        .fold(0u8, |differ, (a, b)| differ | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn siv() -> Siv {
        Siv::new(&SymmetricKey::from([1; 32]), Domain::SEAL)
    }

    #[test]
    fn open_inverts_seal() {
        bolero::check!()
            .with_type::<(Vec<u8>, Vec<u8>)>()
            .for_each(|(aad, plaintext)| {
                let (nonce, ciphertext) = siv().seal(aad, plaintext).expect("seals");
                assert_eq!(ciphertext.len(), plaintext.len() + TAG_LEN);
                let opened = siv().open(aad, &nonce, &ciphertext).expect("opens");
                assert_eq!(opened.as_slice(), plaintext.as_slice());
            });
    }

    /// The length prefix keeps bytes from moving between the associated
    /// data and the plaintext.
    #[test]
    fn the_nonce_separates_aad_from_plaintext() {
        assert_ne!(siv().nonce(b"key", b"ed"), siv().nonce(b"keyed", b""));
    }

    #[test]
    fn domains_derive_different_subkeys() {
        let key = SymmetricKey::from([1; 32]);
        let (nonce, ciphertext) = Siv::new(&key, Domain::SEAL)
            .seal(b"aad", b"keyhive")
            .expect("seals");
        assert_eq!(
            Siv::new(&key, Domain::CONTENT).open(b"aad", &nonce, &ciphertext),
            Err(OpenError::Decryption)
        );
    }

    /// A ciphertext that authenticates, but whose nonce is not its synthetic
    /// nonce (here, another plaintext's), is refused: the check is what
    /// commits it to one key.
    #[test]
    fn a_nonce_that_is_not_synthetic_is_refused() {
        let nonce = siv().nonce(b"aad", b"another plaintext");
        let ciphertext = siv().encrypt(&nonce, b"aad", b"forged").expect("encrypts");
        assert_eq!(
            siv().open(b"aad", &nonce, &ciphertext),
            Err(OpenError::NonceMismatch)
        );
    }

    #[test]
    fn nonces_match_only_when_every_byte_does() {
        let nonce = [7u8; NONCE_LEN];
        assert!(nonces_match(&nonce, &nonce));

        for at in [0, 11, 23] {
            let mut other = nonce;
            other[at] ^= 0x80;
            assert!(!nonces_match(&nonce, &other), "byte {at} differs");
        }

        // Two bytes that differ by the same bit: an XOR of the differences
        // would cancel, so every difference has to count.
        let mut twice = nonce;
        twice[3] ^= 1;
        twice[17] ^= 1;
        assert!(!nonces_match(&nonce, &twice));
    }
}
