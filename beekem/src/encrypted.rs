//! Secrets sealed for their readers: BeeKEM node secrets, sealed to the keys
//! of a sibling's resolution by encapsulation or to their own child's
//! subtree, and the root secrets wrapped by an invitation.

use crate::{error::CgkaError, id::TreeId, pcs_key::PcsKey};
use alloc::vec::Vec;
use core::marker::PhantomData;
use keyhive_codec::{
    error::DecodeError,
    prefixed::{decode_bytes, encode_bytes},
    traits::{decode_exact, Decode, Encode, StreamDecode},
};
use keyhive_crypto::{
    context::Context,
    digest::Digest,
    share_key::{KemCiphertext, ShareKey, ShareSecretKey},
    symmetric_key::SymmetricKey,
};
use tracing::instrument;
use zeroize::Zeroizing;

const NONCE_LEN: usize = 24;
const AEAD_TAG_LEN: usize = 16;

/// Bytes [`SymmetricKey::try_seal`] adds to its plaintext: its nonce and its
/// AEAD tag.
const SEAL_OVERHEAD: usize = NONCE_LEN + AEAD_TAG_LEN;

/// A secret that is sealed for a reader. Its type picks the key derivation,
/// so a sealed node secret never opens as an invitation's root secret, or the
/// reverse.
pub trait Sealable {
    /// The context its key is derived under, from an encapsulation.
    const CONTEXT: Context;

    /// The secret's bytes, as sealed. Borrowed: a copy would not be wiped.
    fn secret_bytes(&self) -> &[u8];
}

/// A BeeKEM node's secret, sealed to a node of its sibling's resolution.
impl Sealable for ShareSecretKey {
    const CONTEXT: Context = Context::CGKA_NODE_SECRET_KEY;

    fn secret_bytes(&self) -> &[u8] {
        self.as_slice()
    }
}

/// A root secret, sealed to an invitee so they can read what came before
/// their add.
impl Sealable for PcsKey {
    const CONTEXT: Context = Context::CGKA_INVITATION_KEY;

    fn secret_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// A `T` sealed under a key its readers already hold: `nonce ‖ ciphertext ‖
/// tag`, from [`SymmetricKey::try_seal`]. Opening checks the synthetic nonce,
/// so a seal opens under only one key and associated data.
pub struct SealedSecret<T> {
    sealed: Vec<u8>,
    _plaintext_tag: PhantomData<T>,
}

impl<T> SealedSecret<T> {
    /// Seal `secret` under `key`, bound to `aad`.
    fn seal(key: &SymmetricKey, secret: &[u8], aad: &[u8]) -> Result<Self, CgkaError> {
        let sealed = key.try_seal(secret, aad).map_err(CgkaError::Encryption)?;
        Ok(SealedSecret {
            sealed,
            _plaintext_tag: PhantomData,
        })
    }

    /// Open under `key` with `aad`.
    fn open(
        &self,
        key: &SymmetricKey,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, chacha20poly1305::Error> {
        key.try_open(&self.sealed, aad)
    }
}

impl SealedSecret<ShareSecretKey> {
    /// Seal a parent's new secret for its child's subtree: under a key every
    /// holder of `child_sk` derives, bound to the tree, the child's key and the
    /// parent's new key.
    #[instrument(skip_all)]
    pub fn seal_for_child(
        doc_id: &TreeId,
        secret: &ShareSecretKey,
        child_sk: &ShareSecretKey,
        parent_pk: &ShareKey,
    ) -> Result<Self, CgkaError> {
        let aad = node_aad(doc_id, &child_sk.share_key().digest(), &parent_pk.digest());
        Self::seal(
            &child_sk.derive_key(Context::CGKA_CHILD_SECRET_KEY),
            secret.secret_bytes(),
            &aad,
        )
    }

    /// Open with `child_sk`, the secret of the child that sealed this parent
    /// secret, which has key `parent_pk`.
    #[instrument(skip_all)]
    pub fn open_as_child(
        &self,
        doc_id: &TreeId,
        child_sk: &ShareSecretKey,
        parent_pk: &ShareKey,
    ) -> Result<Zeroizing<Vec<u8>>, chacha20poly1305::Error> {
        let aad = node_aad(doc_id, &child_sk.share_key().digest(), &parent_pk.digest());
        self.open(&child_sk.derive_key(Context::CGKA_CHILD_SECRET_KEY), &aad)
    }
}

impl SealedSecret<PcsKey> {
    /// Seal a root secret for an invitee, under the key an encapsulation to
    /// its prekey gave, bound to the tree, the prekey and the update the
    /// secret is from.
    pub fn seal_invited(
        key: &SymmetricKey,
        doc_id: &TreeId,
        invitee: &Digest<ShareKey>,
        update_op_hash: &[u8],
        secret: &PcsKey,
    ) -> Result<Self, CgkaError> {
        Self::seal(
            key,
            secret.secret_bytes(),
            &invitation_aad(doc_id, invitee, update_op_hash),
        )
    }

    /// Open a root secret sealed by [`Self::seal_invited`].
    pub fn open_invited(
        &self,
        key: &SymmetricKey,
        doc_id: &TreeId,
        invitee: &Digest<ShareKey>,
        update_op_hash: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, chacha20poly1305::Error> {
        self.open(key, &invitation_aad(doc_id, invitee, update_op_hash))
    }
}

/// A `T` sealed for the holder of one share key's secret: an encapsulation
/// to that key ([`Sealable::CONTEXT`] names the derivation), the seal, and
/// the key's digest, so its holder finds which of its keys opens it.
///
/// The seal's associated data is the tree and the digests of the encrypter's
/// and the recipient's keys (`tree_id ‖ H(encrypter) ‖ H(paired)`). A
/// ciphertext therefore opens only as a `T`, only in its tree, and only
/// between the two keys it was sealed for.
pub struct EncryptedSecret<T> {
    /// The encapsulation to the paired key.
    pub ct: KemCiphertext,

    /// The secret, sealed under the key the encapsulation gives.
    sealed: SealedSecret<T>,

    /// The digest of the share key the secret is sealed to.
    pub paired: Digest<ShareKey>,
}

impl<T: Sealable> EncryptedSecret<T> {
    /// Seal `secret` for the holder of `paired_pk`'s secret. `encrypter_pk`
    /// is the key of the node that encrypts, bound into the seal.
    #[instrument(skip_all)]
    pub fn encrypt<R: rand::CryptoRng>(
        doc_id: &TreeId,
        secret: &T,
        encrypter_pk: &ShareKey,
        paired_pk: &ShareKey,
        csprng: &mut R,
    ) -> Result<Self, CgkaError> {
        let (ct, key) = paired_pk.encapsulate_key(T::CONTEXT, secret.secret_bytes(), csprng);
        let paired = paired_pk.digest();
        let aad = node_aad(doc_id, &encrypter_pk.digest(), &paired);
        Ok(EncryptedSecret {
            ct,
            sealed: SealedSecret::seal(&key, secret.secret_bytes(), &aad)?,
            paired,
        })
    }

    /// Open with `paired_sk`, the secret of the key this is sealed to, given
    /// the encrypter's key.
    #[instrument(skip_all)]
    pub fn try_paired_decrypt(
        &self,
        doc_id: &TreeId,
        paired_sk: &ShareSecretKey,
        encrypter_pk: &ShareKey,
    ) -> Result<Zeroizing<Vec<u8>>, chacha20poly1305::Error> {
        let key = paired_sk.decapsulate_key(&self.ct, T::CONTEXT);
        let aad = node_aad(doc_id, &encrypter_pk.digest(), &self.paired);
        self.sealed.open(&key, &aad)
    }
}

/// `tree_id ‖ encrypter ‖ paired`: the associated data of a node secret's
/// seals, with both keys by digest.
fn node_aad(doc_id: &TreeId, encrypter: &Digest<ShareKey>, paired: &Digest<ShareKey>) -> Vec<u8> {
    [doc_id.as_slice(), encrypter.as_slice(), paired.as_slice()].concat()
}

/// `tree_id ‖ invitee ‖ update_op_hash`: the associated data of a root
/// secret an invitation wraps.
fn invitation_aad(doc_id: &TreeId, invitee: &Digest<ShareKey>, update_op_hash: &[u8]) -> Vec<u8> {
    [doc_id.as_slice(), invitee.as_slice(), update_op_hash].concat()
}

// By hand: `#[derive]` would also require `T: Clone + Ord + Hash`, but `T`
// only names the secret type sealed inside, and secret keys implement neither.
impl<T> Clone for SealedSecret<T> {
    fn clone(&self) -> Self {
        SealedSecret {
            sealed: self.sealed.clone(),
            _plaintext_tag: PhantomData,
        }
    }
}

impl<T> PartialEq for SealedSecret<T> {
    fn eq(&self, other: &Self) -> bool {
        self.sealed == other.sealed
    }
}

impl<T> Eq for SealedSecret<T> {}

impl<T> PartialOrd for SealedSecret<T> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for SealedSecret<T> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.sealed.cmp(&other.sealed)
    }
}

impl<T> core::hash::Hash for SealedSecret<T> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.sealed.hash(state);
    }
}

impl<T> core::fmt::Debug for SealedSecret<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealedSecret")
            .field("sealed", &self.sealed)
            .finish()
    }
}

impl<T> Clone for EncryptedSecret<T> {
    fn clone(&self) -> Self {
        EncryptedSecret {
            ct: self.ct.clone(),
            sealed: self.sealed.clone(),
            paired: self.paired,
        }
    }
}

impl<T> PartialEq for EncryptedSecret<T> {
    fn eq(&self, other: &Self) -> bool {
        self.ct == other.ct && self.sealed == other.sealed && self.paired == other.paired
    }
}

impl<T> Eq for EncryptedSecret<T> {}

impl<T> PartialOrd for EncryptedSecret<T> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for EncryptedSecret<T> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (&self.ct, &self.sealed, &self.paired).cmp(&(&other.ct, &other.sealed, &other.paired))
    }
}

impl<T> core::hash::Hash for EncryptedSecret<T> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.ct.hash(state);
        self.sealed.hash(state);
        self.paired.hash(state);
    }
}

impl<T> core::fmt::Debug for EncryptedSecret<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EncryptedSecret")
            .field("ct", &self.ct)
            .field("sealed", &self.sealed)
            .field("paired", &self.paired)
            .finish()
    }
}

/// Up to a few blocks of arbitrary sealed bytes, never shorter than a nonce
/// and a tag, so that every value has an encoding that decodes.
#[cfg(any(test, feature = "arbitrary"))]
impl<'a, T> arbitrary::Arbitrary<'a> for SealedSecret<T> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut sealed = <[u8; SEAL_OVERHEAD]>::arbitrary(u)?.to_vec();
        sealed.extend(Vec::<u8>::arbitrary(u)?);
        Ok(SealedSecret {
            sealed,
            _plaintext_tag: PhantomData,
        })
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl<'a, T> arbitrary::Arbitrary<'a> for EncryptedSecret<T> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(EncryptedSecret {
            ct: KemCiphertext::arbitrary(u)?,
            sealed: SealedSecret::arbitrary(u)?,
            paired: Digest::arbitrary(u)?,
        })
    }
}

/// `sealed_len:bijou32 ‖ sealed`.
impl<T> Encode for SealedSecret<T> {
    fn encode_into(&self, out: &mut Vec<u8>) {
        encode_bytes(&self.sealed, out);
    }
}

impl<T> Decode for SealedSecret<T> {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

impl<T> StreamDecode for SealedSecret<T> {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let (sealed, rest) = decode_bytes(bytes)?;
        if sealed.len() < SEAL_OVERHEAD {
            return Err(DecodeError::InvalidField("sealed"));
        }
        Ok((
            SealedSecret {
                sealed: sealed.to_vec(),
                _plaintext_tag: PhantomData,
            },
            rest,
        ))
    }
}

/// `ct ‖ sealed ‖ paired`.
impl<T> Encode for EncryptedSecret<T> {
    fn encode_into(&self, out: &mut Vec<u8>) {
        self.ct.encode_into(out);
        self.sealed.encode_into(out);
        self.paired.encode_into(out);
    }
}

impl<T> Decode for EncryptedSecret<T> {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode_exact(bytes)
    }
}

impl<T> StreamDecode for EncryptedSecret<T> {
    fn decode_next(bytes: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let (ct, rest) = KemCiphertext::decode_next(bytes)?;
        let (sealed, rest) = SealedSecret::decode_next(rest)?;
        let (paired, rest) = Digest::decode_next(rest)?;
        Ok((EncryptedSecret { ct, sealed, paired }, rest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyhive_crypto::signer::SigningKey;

    fn doc(n: u8) -> TreeId {
        TreeId::from(&SigningKey::from_seed(&[n; 32]))
    }

    fn share_sk(n: u8) -> ShareSecretKey {
        ShareSecretKey::force_from_bytes([n; 32])
    }

    #[test]
    fn codec_laws() {
        keyhive_codec::laws::round_trip::<SealedSecret<ShareSecretKey>>();
        keyhive_codec::laws::stream::<SealedSecret<ShareSecretKey>>();
        keyhive_codec::laws::round_trip::<EncryptedSecret<ShareSecretKey>>();
        keyhive_codec::laws::stream::<EncryptedSecret<ShareSecretKey>>();
    }

    /// The paired key's holder opens a node secret in the tree it was sealed
    /// in, between the keys it was sealed for, and in no other tree.
    #[test]
    fn a_node_secret_opens_only_in_its_tree_and_for_its_keys() {
        let (secret, encrypter, paired) = (share_sk(1), share_sk(2), share_sk(3));
        let sealed = EncryptedSecret::encrypt(
            &doc(1),
            &secret,
            &encrypter.share_key(),
            &paired.share_key(),
            &mut rand::rng(),
        )
        .expect("seals");
        assert_eq!(sealed.paired, paired.share_key().digest());
        assert_eq!(
            sealed.try_paired_decrypt(&doc(1), &paired, &encrypter.share_key()),
            Ok(Zeroizing::new(secret.as_slice().to_vec()))
        );
        for (tree, sk, encrypter_pk) in [
            (doc(2), &paired, encrypter.share_key()),
            (doc(1), &share_sk(4), encrypter.share_key()),
            (doc(1), &paired, share_sk(5).share_key()),
        ] {
            assert_eq!(
                sealed.try_paired_decrypt(&tree, sk, &encrypter_pk),
                Err(chacha20poly1305::Error)
            );
        }
    }

    /// Node secrets and invitations' root secrets derive their keys under
    /// different contexts, so one does not open as the other, though their
    /// bytes decode as either.
    #[test]
    fn a_node_secret_does_not_open_as_an_invitation_secret() {
        let (encrypter, paired) = (share_sk(2), share_sk(3));
        let node_secret = EncryptedSecret::encrypt(
            &doc(1),
            &share_sk(1),
            &encrypter.share_key(),
            &paired.share_key(),
            &mut rand::rng(),
        )
        .expect("seals");
        let as_invitation: EncryptedSecret<PcsKey> =
            EncryptedSecret::decode(node_secret.encode().as_bytes()).expect("same layout");
        assert_eq!(
            as_invitation.try_paired_decrypt(&doc(1), &paired, &encrypter.share_key()),
            Err(chacha20poly1305::Error)
        );
    }

    /// The child's subtree opens its parent's secret with the child's secret,
    /// and only for that parent key and tree.
    #[test]
    fn a_child_seal_opens_with_the_child_secret_only() {
        let (secret, child, parent_pk) = (share_sk(1), share_sk(2), share_sk(1).share_key());
        let sealed =
            SealedSecret::seal_for_child(&doc(1), &secret, &child, &parent_pk).expect("seals");
        assert_eq!(
            sealed.open_as_child(&doc(1), &child, &parent_pk),
            Ok(Zeroizing::new(secret.as_slice().to_vec()))
        );
        for (tree, sk, pk) in [
            (doc(2), &child, parent_pk.clone()),
            (doc(1), &share_sk(3), parent_pk.clone()),
            (doc(1), &child, share_sk(4).share_key()),
        ] {
            assert_eq!(
                sealed.open_as_child(&tree, sk, &pk),
                Err(chacha20poly1305::Error)
            );
        }
    }

    /// An invited root secret opens under the invitation's key only for its
    /// own invitee and update.
    #[test]
    fn an_invited_secret_opens_only_for_its_invitee_and_update() {
        let invitee = share_sk(5);
        let (ct, key) =
            invitee
                .share_key()
                .encapsulate_key(PcsKey::CONTEXT, b"hedge", &mut rand::rng());
        let secret = PcsKey::new(share_sk(1));
        let digest = invitee.share_key().digest();
        let sealed =
            SealedSecret::seal_invited(&key, &doc(1), &digest, b"op1", &secret).expect("seals");
        let opened_key = invitee.decapsulate_key(&ct, PcsKey::CONTEXT);
        assert_eq!(
            sealed.open_invited(&opened_key, &doc(1), &digest, b"op1"),
            Ok(Zeroizing::new(secret.0.as_slice().to_vec()))
        );
        assert!(sealed
            .open_invited(&opened_key, &doc(1), &digest, b"op2")
            .is_err());
        assert!(sealed
            .open_invited(
                &opened_key,
                &doc(1),
                &share_sk(6).share_key().digest(),
                b"op1"
            )
            .is_err());
    }
}
