//! Encrypted content, with its public metadata.
//!
//! A block's body is encrypted in chunks. Each chunk authenticates on its own
//! (its index and whether it is last are in its AAD), so the format allows a
//! reader to stream a block through bounded memory or decrypt only the chunks
//! a byte range needs. The reader here does neither yet: it
//! decrypts every chunk.
//!
//! ```text
//! "KHE" ‖ version ‖ content_ref ‖ pred_refs:32 ‖ group_secret_hash:32
//!       ‖ group_secret_origin_hash:32 ‖ origin_op_len ‖ origin_op
//!       ‖ ( nonce_i:24 ‖ ciphertext_i )+                          to the end
//!
//! envelope = count ‖ ( content_ref ‖ key:32 )* ‖ payload
//! body     = envelope ‖ 0x80 ‖ 0x00*
//! aad_i    = BLAKE3(doc_id ‖ header) ‖ i:u64 ‖ last:u8
//! nonce_i  = keyed BLAKE3(nonce_key, aad_i ‖ chunk_i)[..24]
//! ```
//!
//! Every body is a padded [`Envelope`](crate::envelope::Envelope): the keys
//! of the block's ancestors, each content ref once in ascending order of its
//! encoding, then the payload. A block with no ancestors has a count of zero.
//! The envelope is [padded](crate::padding) into the body, so the
//! ciphertext's length shows only which of a fixed set of lengths the body
//! was rounded up to. The payload starts after the ancestors, and ends at the
//! body's last nonzero byte, the marker. A reader of a range would need the
//! chunks that hold the ancestors, usually just the first, to find where the
//! payload starts, and would find the marker by decrypting back from the last
//! chunk: for a large body the padding can fill several chunks.
//!
//! Every chunk but the last contains [`CHUNK_LEN`] bytes of the body, and the
//! last at most that: a body whose length is a multiple of [`CHUNK_LEN`], as
//! every padded length from 2 MiB is, ends in a full chunk. The last chunk is
//! empty only when the whole body is, which no padded body is; the rule makes
//! the chunking canonical. The nonce is
//! synthetic: decryption recomputes it from the plaintext and rejects a
//! mismatch, which commits each chunk to one key. Without that, one
//! ciphertext could decrypt under two keys to two plaintexts, and a causal
//! envelope containing the second key would show its readers a different history.
//!
//! `origin_op` is usually empty, which its varint length encodes as one zero
//! byte. When the write that produced the block had to rotate the writer's key
//! in the document's CGKA group, the header contains the signed frame of that
//! update. The update is the CGKA operation whose digest is
//! `group_secret_origin_hash`. A reader that does not have the update yet can get it from the
//! block instead of waiting for it to arrive by sync. This crate does not
//! interpret the bytes.

use crate::{
    application_secret::{GroupSecret, GroupSecretOrigin},
    padding::{written_len, PaddedBody, Unpadded},
    reference::ContentRef,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use core::{convert::Infallible, marker::PhantomData};
use keyhive_codec::{
    error::DecodeError,
    prefixed::{decode_bytes, encode_bytes, encode_len},
    traits::{Decode, Encode, StreamDecode},
};
use keyhive_crypto::{
    context::Context,
    digest::Digest,
    identifier::Identifier,
    secret::{write_secret, Sink},
    signable::{Kind, Kinded, TAG},
    siv::{nonces_match, synthetic_nonce},
    symmetric_key::SymmetricKey,
};
use tracing::instrument;
use zeroize::Zeroizing;

/// The first bytes of encrypted content: Keyhive's tag, then `E`, which the
/// kind registry reserves for it.
pub const CONTENT_TAG: [u8; 3] = [TAG[0], TAG[1], b'E'];

/// The version of the content format. Version 2 adds `origin_op` to the
/// header. Version 1 did not have it, and version 0 also did not pad the body
/// (see [`padding`](crate::padding)). Both are refused.
pub const CONTENT_VERSION: u8 = 2;

/// Plaintext bytes in every chunk but the last.
pub const CHUNK_LEN: usize = 64 * 1024;

const NONCE_LEN: usize = 24;
const AEAD_TAG_LEN: usize = 16;

/// Bytes a chunk adds to its plaintext: its nonce and its AEAD tag.
pub const CHUNK_OVERHEAD: usize = NONCE_LEN + AEAD_TAG_LEN;

const FULL_CHUNK: usize = CHUNK_LEN + CHUNK_OVERHEAD;

/// A block of encrypted content, with the public header readers need to find
/// its key.
///
/// `T` is the type the payload is expected to be. The chunks are always
/// well formed (see the [module docs](self)): construction and decoding check
/// their lengths.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EncryptedContent<T, Cr: ContentRef> {
    /// The content ref the block's key is derived for.
    pub content_ref: Cr,

    /// The block's predecessors, also in its key.
    pub pred_refs: Digest<PredecessorRefs<Cr>>,

    /// The CGKA group secret the block's key is derived from.
    pub group_secret_hash: Digest<GroupSecret>,

    /// The CGKA operation that generated the group secret.
    pub group_secret_origin_hash: Digest<GroupSecretOrigin>,

    /// That operation's signed frame, if the write rotated the writer's key.
    /// Otherwise empty.
    origin_op: Vec<u8>,

    /// `( nonce_i ‖ ciphertext_i )+`.
    chunks: Vec<u8>,

    _plaintext_tag: PhantomData<T>,
}

impl<T, Cr: ContentRef> EncryptedContent<T, Cr> {
    /// Encrypt `body` for the document `doc_id`, under the block's
    /// application key. The body is an encoded
    /// [`Envelope`](crate::envelope::Envelope), padded; readers refuse
    /// anything else. Writers use
    /// [`ApplicationSecret::try_encrypt`](crate::application_secret::ApplicationSecret::try_encrypt),
    /// which encodes and pads it.
    #[allow(clippy::too_many_arguments)]
    #[instrument(skip_all)]
    pub fn encrypt(
        key: &SymmetricKey,
        doc_id: Identifier,
        content_ref: Cr,
        pred_refs: Digest<PredecessorRefs<Cr>>,
        group_secret_hash: Digest<GroupSecret>,
        group_secret_origin_hash: Digest<GroupSecretOrigin>,
        origin_op: &[u8],
        body: &PaddedBody,
    ) -> Result<Self, chacha20poly1305::Error> {
        let body = body.as_slice();
        let mut content = EncryptedContent {
            content_ref,
            pred_refs,
            group_secret_hash,
            group_secret_origin_hash,
            origin_op: origin_op.to_vec(),
            chunks: Vec::with_capacity(body.len()),
            _plaintext_tag: PhantomData,
        };
        let keys = ChunkKeys::new(key, doc_id, &content.header());
        let mut chunks = (0u64..)
            .zip(
                body.chunks(CHUNK_LEN)
                    .chain(body.is_empty().then_some(&[][..])),
            )
            .peekable();
        while let Some((i, chunk)) = chunks.next() {
            let aad = keys.aad(i, chunks.peek().is_none());
            let nonce = keys.nonce(&aad, chunk);
            // Wiped when dropped, so a chunk that fails to encrypt leaves no
            // plaintext behind, and sized for the tag, so appending it does
            // not reallocate.
            let mut buf = Zeroizing::new(Vec::with_capacity(chunk.len() + AEAD_TAG_LEN));
            buf.extend_from_slice(chunk);
            keys.cipher
                .encrypt_in_place(&XNonce::from(nonce), &aad, &mut *buf)?;
            content.chunks.extend_from_slice(&nonce);
            content.chunks.extend_from_slice(&buf);
        }
        Ok(content)
    }

    /// Decrypt the body with the block's application key, for the document
    /// `doc_id`. The body is returned [padded](crate::padding), so this is
    /// not public: readers use
    /// [`Envelope::open`](crate::envelope::Envelope::open), which also strips
    /// the padding and decodes the envelope.
    ///
    /// Each chunk must authenticate, and its nonce must be the synthetic nonce
    /// of what it decrypts to. If one does not, the chunks already decrypted
    /// are wiped. The body holds its ancestors' keys, so it is wiped when
    /// dropped.
    #[instrument(skip_all)]
    pub(crate) fn try_decrypt(
        &self,
        key: &SymmetricKey,
        doc_id: Identifier,
    ) -> Result<Zeroizing<Vec<u8>>, ContentDecryptError> {
        let keys = ChunkKeys::new(key, doc_id, &self.header());
        // Never grows: the plaintext is shorter than the chunks.
        let mut plaintext = Zeroizing::new(Vec::with_capacity(self.chunks.len()));
        let mut chunks = (0u64..).zip(self.chunks.chunks(FULL_CHUNK)).peekable();
        while let Some((i, chunk)) = chunks.next() {
            let (nonce, ciphertext) = chunk
                .split_first_chunk::<NONCE_LEN>()
                .expect("every chunk contains its nonce and tag");
            let aad = keys.aad(i, chunks.peek().is_none());
            let mut buf = Zeroizing::new(ciphertext.to_vec());
            keys.cipher
                .decrypt_in_place(&XNonce::from(*nonce), &aad, &mut *buf)?;
            if !nonces_match(&keys.nonce(&aad, &buf), nonce) {
                return Err(ContentDecryptError::NonceMismatch);
            }
            plaintext.extend_from_slice(&buf);
        }
        Ok(plaintext)
    }

    /// The chunks: `( nonce_i ‖ ciphertext_i )+`.
    pub fn chunks(&self) -> &[u8] {
        &self.chunks
    }

    /// The signed frame of the CGKA operation that originated the group
    /// secret, if the writer included it. The bytes are not verified. They may
    /// not decode or may be a different operation.
    pub fn origin_op(&self) -> Option<&[u8]> {
        (!self.origin_op.is_empty()).then_some(&self.origin_op[..])
    }

    /// BLAKE3 of the encoding, which starts with `KHE`. Identifies these bytes,
    /// not the content. The same plaintext under another key differs.
    pub fn digest(&self) -> Digest<Self> {
        Digest::from(blake3::hash(self.encode().as_bytes()))
    }

    /// `"KHE" ‖ version ‖ content_ref ‖ pred_refs ‖ group_secret_hash ‖
    /// group_secret_origin_hash ‖ origin_op_len ‖ origin_op`.
    fn header(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_header(&mut out);
        out
    }

    fn encode_header(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&CONTENT_TAG);
        out.push(CONTENT_VERSION);
        self.content_ref.encode_into(out);
        self.pred_refs.encode_into(out);
        self.group_secret_hash.encode_into(out);
        self.group_secret_origin_hash.encode_into(out);
        encode_bytes(&self.origin_op, out);
    }
}

/// The header, then the chunks to the end. It is not self-delimiting, so a
/// container of several frames must store each frame's length.
impl<T, Cr: ContentRef> Encode for EncryptedContent<T, Cr> {
    fn encode_into(&self, out: &mut Vec<u8>) {
        self.encode_header(out);
        out.extend_from_slice(&self.chunks);
    }
}

impl<T, Cr: ContentRef> Decode for EncryptedContent<T, Cr> {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let (tag, rest) = bytes
            .split_first_chunk::<3>()
            .ok_or(DecodeError::UnexpectedEnd)?;
        if tag[..2] != TAG {
            return Err(DecodeError::NotKeyhive);
        }
        if tag[2] != CONTENT_TAG[2] {
            return Err(DecodeError::UnexpectedKind(tag[2]));
        }
        let (&version, rest) = rest.split_first().ok_or(DecodeError::UnexpectedEnd)?;
        if version != CONTENT_VERSION {
            return Err(DecodeError::UnsupportedVersion {
                kind: CONTENT_TAG[2],
                version,
            });
        }
        let (content_ref, rest) = Cr::decode_next(rest)?;
        let (pred_refs, rest) = Digest::decode_next(rest)?;
        let (group_secret_hash, rest) = Digest::decode_next(rest)?;
        let (group_secret_origin_hash, rest) = Digest::decode_next(rest)?;
        let (origin_op, chunks) = decode_bytes(rest)?;
        chunk_count(chunks.len()).ok_or(DecodeError::InvalidField("chunks"))?;
        Ok(EncryptedContent {
            content_ref,
            pred_refs,
            group_secret_hash,
            group_secret_origin_hash,
            origin_op: origin_op.to_vec(),
            chunks: chunks.to_vec(),
            _plaintext_tag: PhantomData,
        })
    }
}

/// Pads and encrypts arbitrary bytes, with arbitrary header fields, under an
/// arbitrary key and document, so the chunks are always well formed. Three
/// layouts are drawn: a short body, a full chunk before an arbitrary tail (so
/// a non-final chunk), and a plaintext that pads to exactly one full chunk.
#[cfg(any(test, feature = "arbitrary"))]
impl<'a, T, Cr: ContentRef + arbitrary::Arbitrary<'a>> arbitrary::Arbitrary<'a>
    for EncryptedContent<T, Cr>
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let key = SymmetricKey::from(<[u8; 32]>::arbitrary(u)?);
        let doc_id = Identifier::arbitrary(u)?;
        let fill = u8::arbitrary(u)?;
        let plaintext = match u8::arbitrary(u)? % 3 {
            0 => Vec::<u8>::arbitrary(u)?,
            1 => {
                let mut plaintext = alloc::vec![fill; CHUNK_LEN];
                plaintext.extend(Vec::<u8>::arbitrary(u)?);
                plaintext
            }
            // Pads to `padded_len(CHUNK_LEN - 1) == CHUNK_LEN`: one full chunk.
            _ => alloc::vec![fill; CHUNK_LEN - 1],
        };
        EncryptedContent::encrypt(
            &key,
            doc_id,
            Cr::arbitrary(u)?,
            Digest::from(<[u8; 32]>::arbitrary(u)?),
            Digest::from(<[u8; 32]>::arbitrary(u)?),
            Digest::from(<[u8; 32]>::arbitrary(u)?),
            &Vec::<u8>::arbitrary(u)?,
            &PaddedBody::pad(&plaintext),
        )
        .map_err(|_| arbitrary::Error::IncorrectFormat)
    }
}

/// The content refs a block references as its predecessors. Only their
/// digest is used, hashed into the block's key, so the type is never
/// built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PredecessorRefs<Cr>(Infallible, PhantomData<Cr>);

impl<Cr: ContentRef> PredecessorRefs<Cr> {
    /// The digest of `refs` as a set: `count ‖ ref*`, with each distinct ref
    /// once, in ascending order of its encoding. Neither the order a writer
    /// lists them in nor a repeat changes the block's key.
    pub fn digest(refs: &[Cr]) -> Digest<PredecessorRefs<Cr>> {
        let encoded: BTreeSet<Vec<u8>> = refs.iter().map(|r| r.encode().into_bytes()).collect();
        let mut bytes = Vec::new();
        encode_len(encoded.len(), &mut bytes);
        encoded.iter().for_each(|r| bytes.extend_from_slice(r));
        Digest::of_bytes(&bytes)
    }
}

impl<Cr> Kinded for PredecessorRefs<Cr> {
    const KIND: Kind = Kind::PREDECESSOR_REFS;
    const VERSION: u8 = 0;
}

/// Why content did not decrypt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ContentDecryptError {
    /// A chunk does not authenticate: the wrong key or document, or the
    /// ciphertext was changed.
    #[error("content does not decrypt: wrong key or document, or altered")]
    Decryption,

    /// A chunk authenticates, but its nonce is not the synthetic nonce of what
    /// it decrypts to, so it may have been built to decrypt under another key.
    #[error("a chunk's nonce does not match its plaintext")]
    NonceMismatch,
}

/// `chacha20poly1305::Error` contains no details, and is an `Error` only with
/// `std`, so it is not kept as a source.
impl From<chacha20poly1305::Error> for ContentDecryptError {
    fn from(_: chacha20poly1305::Error) -> Self {
        ContentDecryptError::Decryption
    }
}

/// The keys and header digest every chunk of one block uses.
struct ChunkKeys {
    cipher: XChaCha20Poly1305,
    nonce_key: Zeroizing<[u8; 32]>,
    header_digest: [u8; 32],
}

impl ChunkKeys {
    fn new(key: &SymmetricKey, doc_id: Identifier, header: &[u8]) -> Self {
        let mut hasher = Context::CONTENT_HEADER.hasher();
        hasher.update(doc_id.as_bytes());
        hasher.update(header);
        // The cipher keeps, and wipes, its own copy of the key.
        let enc_key = Context::CONTENT_ENCRYPTION_KEY.derive_key(key.as_slice());
        ChunkKeys {
            cipher: XChaCha20Poly1305::new((&*enc_key).into()),
            nonce_key: Context::CONTENT_NONCE_KEY.derive_key(key.as_slice()),
            header_digest: {
                let mut digest = [0; 32];
                hasher.finalize_xof().fill(&mut digest);
                digest
            },
        }
    }

    /// `header_digest ‖ i:u64 ‖ last:u8`.
    fn aad(&self, i: u64, last: bool) -> [u8; 41] {
        let mut aad = [0; 41];
        aad[..32].copy_from_slice(&self.header_digest);
        aad[32..40].copy_from_slice(&i.to_be_bytes());
        aad[40] = u8::from(last);
        aad
    }

    fn nonce(&self, aad: &[u8; 41], chunk: &[u8]) -> [u8; NONCE_LEN] {
        synthetic_nonce(&self.nonce_key, &[aad, chunk])
    }
}

/// `count ‖ ( content_ref ‖ key )*`, each content ref once, in ascending
/// order of their encodings, so the bytes do not depend on the order given.
/// Where a ref is listed more than once, its last key is kept.
pub(crate) fn encode_ancestors<
    'a,
    Cr: ContentRef + 'a,
    A: IntoIterator<Item = (&'a Cr, &'a SymmetricKey)>,
>(
    ancestors: A,
    out: &mut Vec<u8>,
) {
    EnvelopeLayout::new(ancestors, &[]).write_to(out);
}

/// A block's body: the envelope `count ‖ ( content_ref ‖ key )* ‖ payload`,
/// with the ancestors as [`encode_ancestors`] writes them, padded to
/// [`padded_len`](crate::padding::padded_len).
pub(crate) fn encode_body<
    'a,
    Cr: ContentRef + 'a,
    A: IntoIterator<Item = (&'a Cr, &'a SymmetricKey)>,
>(
    ancestors: A,
    payload: &[u8],
) -> PaddedBody {
    PaddedBody::write(&EnvelopeLayout::new(ancestors, payload))
}

/// The envelope alone, as [`encode_body`] writes it before padding it, in a
/// buffer that is wiped when dropped and never grows.
pub(crate) fn encode_envelope<
    'a,
    Cr: ContentRef + 'a,
    A: IntoIterator<Item = (&'a Cr, &'a SymmetricKey)>,
>(
    ancestors: A,
    payload: &[u8],
) -> Zeroizing<Vec<u8>> {
    let envelope = EnvelopeLayout::new(ancestors, payload);
    write_secret(written_len(&envelope), |out| envelope.write_to(out))
}

/// An envelope ready to write, so its length is known before it is written
/// into a buffer of that length. The only place an envelope is laid out.
struct EnvelopeLayout<'a, 'p> {
    /// By their encoded content refs, each once and in ascending order of
    /// the encodings. The keys are borrowed, not copied.
    ancestors: BTreeMap<Vec<u8>, &'a SymmetricKey>,

    payload: &'p [u8],
}

impl<'a, 'p> EnvelopeLayout<'a, 'p> {
    /// Where a ref is listed more than once, its last key is kept.
    fn new<Cr: ContentRef + 'a, A: IntoIterator<Item = (&'a Cr, &'a SymmetricKey)>>(
        ancestors: A,
        payload: &'p [u8],
    ) -> Self {
        let ancestors: BTreeMap<_, _> = ancestors
            .into_iter()
            .map(|(content_ref, key)| (content_ref.encode().into_bytes(), key))
            .collect();
        EnvelopeLayout { ancestors, payload }
    }
}

impl Unpadded for EnvelopeLayout<'_, '_> {
    fn write_to<S: Sink>(&self, out: &mut S) {
        let mut count = Vec::new();
        encode_len(self.ancestors.len(), &mut count);
        out.put(&count);
        for (content_ref, key) in &self.ancestors {
            out.put(content_ref);
            out.put(key.as_slice());
        }
        out.put(self.payload);
    }
}

/// The number of chunks in `len` bytes of them, if they are well formed: at
/// least one, every one but the last full, and the last non-empty unless it
/// is the only one. Each plaintext has exactly one chunking.
fn chunk_count(len: usize) -> Option<usize> {
    let count = len.div_ceil(FULL_CHUNK).max(1);
    let last = len.checked_sub((count - 1) * FULL_CHUNK)?;
    let well_formed = last >= CHUNK_OVERHEAD && (count == 1 || last > CHUNK_OVERHEAD);
    well_formed.then_some(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use ed25519_dalek::SigningKey;

    type Content = EncryptedContent<Vec<u8>, [u8; 32]>;

    fn doc(n: u8) -> Identifier {
        Identifier::from(&SigningKey::from_bytes(&[n; 32]))
    }

    fn key(n: u8) -> SymmetricKey {
        SymmetricKey::from([n; 32])
    }

    fn encrypt(plaintext: &[u8]) -> Content {
        encrypt_with_origin(plaintext, &[])
    }

    fn encrypt_with_origin(plaintext: &[u8], origin_op: &[u8]) -> Content {
        EncryptedContent::encrypt(
            &key(1),
            doc(1),
            [2; 32],
            PredecessorRefs::digest(&[[3; 32]]),
            [4; 32].into(),
            [5; 32].into(),
            origin_op,
            &PaddedBody::unchecked(plaintext),
        )
        .expect("a fresh key encrypts")
    }

    fn reencoded(content: &Content, edit: impl FnOnce(&mut Vec<u8>)) -> Content {
        let mut bytes = content.encode().into_bytes();
        edit(&mut bytes);
        Content::decode(&bytes).expect("the edit keeps the chunk lengths well formed")
    }

    /// The header: tag, version, content ref, three digests and the length
    /// of an empty `origin_op`.
    const HEADER_LEN: usize = 3 + 1 + 32 + 3 * 32 + 1;

    const SIZES: [usize; 8] = [
        0,
        1,
        CHUNK_LEN - 1,
        CHUNK_LEN,
        CHUNK_LEN + 1,
        2 * CHUNK_LEN,
        2 * CHUNK_LEN + 1,
        3 * CHUNK_LEN - 7,
    ];

    #[test]
    fn content_round_trips_at_sizes_around_chunk_boundaries() {
        for len in SIZES {
            let plaintext: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let content = encrypt(&plaintext);
            let chunks = len.div_ceil(CHUNK_LEN).max(1);
            assert_eq!(
                content.chunks().len(),
                len + chunks * CHUNK_OVERHEAD,
                "{len} bytes take {chunks} chunks"
            );
            assert_eq!(
                Content::decode(content.encode().as_bytes()).as_ref(),
                Ok(&content),
                "{len} bytes decode to what encoded them"
            );
            assert_eq!(
                content.try_decrypt(&key(1), doc(1)).as_deref(),
                Ok(&plaintext),
                "{len} bytes decrypt"
            );
        }
    }

    #[test]
    fn a_chunk_holds_64_kib_of_plaintext() {
        assert_eq!(
            encrypt(&vec![0; 65_536]).chunks().len(),
            65_536 + CHUNK_OVERHEAD
        );
        assert_eq!(
            encrypt(&vec![0; 65_537]).chunks().len(),
            65_537 + 2 * CHUNK_OVERHEAD
        );
    }

    #[test]
    fn the_encoding_starts_with_the_header() {
        let bytes = encrypt(b"hi").encode().into_bytes();
        assert_eq!(&bytes[..4], b"KHE\x02");
        assert_eq!(bytes.len(), HEADER_LEN + 2 + CHUNK_OVERHEAD);
    }

    #[test]
    fn the_wrong_key_or_document_does_not_decrypt() {
        let content = encrypt(b"secret");
        assert_eq!(
            content.try_decrypt(&key(9), doc(1)),
            Err(ContentDecryptError::Decryption)
        );
        assert_eq!(
            content.try_decrypt(&key(1), doc(9)),
            Err(ContentDecryptError::Decryption)
        );
    }

    /// Every header field is in every chunk's associated data.
    #[test]
    fn an_edited_header_does_not_decrypt() {
        let content = encrypt_with_origin(b"secret", &[6; 3]);
        let fields = [
            ("content_ref", 4),
            ("pred_refs", 36),
            ("group_secret_hash", 68),
            ("group_secret_origin_hash", 100),
            ("origin_op", 133),
        ];
        for (field, at) in fields {
            let edited = reencoded(&content, |b| b[at] ^= 1);
            assert_eq!(
                edited.try_decrypt(&key(1), doc(1)),
                Err(ContentDecryptError::Decryption),
                "{field} edited"
            );
        }
    }

    #[test]
    fn a_flipped_bit_in_any_chunk_does_not_decrypt() {
        let content = encrypt(&vec![7; 2 * CHUNK_LEN + 3]);
        for at in [
            HEADER_LEN,
            HEADER_LEN + FULL_CHUNK + 30,
            HEADER_LEN + 2 * FULL_CHUNK + 1,
        ] {
            let edited = reencoded(&content, |b| b[at] ^= 1);
            assert!(edited.try_decrypt(&key(1), doc(1)).is_err(), "byte {at}");
        }
    }

    /// Truncation at a chunk boundary, reordering and appending all leave
    /// well-formed lengths, and are caught by each chunk's index and final flag.
    #[test]
    fn dropped_reordered_or_appended_chunks_do_not_decrypt() {
        let content = encrypt(&vec![7; 3 * CHUNK_LEN]);
        let chunk = |i: usize| HEADER_LEN + i * FULL_CHUNK..HEADER_LEN + (i + 1) * FULL_CHUNK;

        let truncated = reencoded(&content, |b| b.truncate(chunk(2).start));
        let reordered = reencoded(&content, |b| {
            let first = b[chunk(0)].to_vec();
            let second = b[chunk(1)].to_vec();
            b[chunk(0)].copy_from_slice(&second);
            b[chunk(1)].copy_from_slice(&first);
        });
        let appended = reencoded(&content, |b| {
            let last = b[chunk(2)].to_vec();
            b.extend_from_slice(&last);
        });
        for (what, edited) in [
            ("truncated", truncated),
            ("reordered", reordered),
            ("appended", appended),
        ] {
            assert_eq!(
                edited.try_decrypt(&key(1), doc(1)),
                Err(ContentDecryptError::Decryption),
                "{what}"
            );
        }
    }

    /// A chunk that authenticates under the right key, but whose nonce is not
    /// its synthetic nonce, is refused: the check after decryption is what
    /// commits a chunk to one key.
    #[test]
    fn a_chunk_whose_nonce_is_not_synthetic_is_refused() {
        let content = encrypt(b"genuine");
        let keys = ChunkKeys::new(&key(1), doc(1), &content.header());
        let nonce = XNonce::from([9; NONCE_LEN]);
        let mut buf = b"forged".to_vec();
        keys.cipher
            .encrypt_in_place(&nonce, &keys.aad(0, true), &mut buf)
            .expect("encrypts");
        let forged = reencoded(&content, |b| {
            b.truncate(HEADER_LEN);
            b.extend_from_slice(&nonce);
            b.extend_from_slice(&buf);
        });
        assert_eq!(
            forged.try_decrypt(&key(1), doc(1)),
            Err(ContentDecryptError::NonceMismatch)
        );
    }

    #[test]
    fn decoding_refuses_another_format() {
        let bytes = encrypt(b"hi").encode().into_bytes();
        let with = |at: usize, byte: u8| {
            let mut b = bytes.clone();
            b[at] = byte;
            Content::decode(&b)
        };
        assert_eq!(with(0, b'X'), Err(DecodeError::NotKeyhive));
        assert_eq!(with(2, b'D'), Err(DecodeError::UnexpectedKind(b'D')));
        // 0 is the unpadded format: its bodies have no padding to strip. 1 has
        // no `origin_op`.
        for version in [0, 1, 3] {
            assert_eq!(
                with(3, version),
                Err(DecodeError::UnsupportedVersion {
                    kind: b'E',
                    version
                }),
                "version {version}"
            );
        }
    }

    #[test]
    fn an_origin_op_survives_decoding_and_does_not_stop_decryption() {
        // Long enough for a two-byte length.
        let content = encrypt_with_origin(b"hi", &[6; 300]);
        let read = Content::decode(content.encode().as_bytes()).expect("decodes");
        assert_eq!(read.origin_op(), Some(&[6; 300][..]));
        assert_eq!(
            read.try_decrypt(&key(1), doc(1)).as_deref(),
            Ok(&b"hi".to_vec())
        );
    }

    #[test]
    fn an_empty_origin_op_is_none() {
        assert_eq!(encrypt(b"hi").origin_op(), None);
    }

    /// Lengths that no chunking produces: none, too short for a nonce and tag,
    /// a final chunk too short, and an empty final chunk after a full one.
    #[test]
    fn decoding_refuses_malformed_chunks() {
        let header = encrypt(b"").encode().into_bytes()[..HEADER_LEN].to_vec();
        for len in [
            0,
            CHUNK_OVERHEAD - 1,
            FULL_CHUNK + 10,
            FULL_CHUNK + CHUNK_OVERHEAD,
        ] {
            let bytes = [header.clone(), vec![0; len]].concat();
            assert_eq!(
                Content::decode(&bytes),
                Err(DecodeError::InvalidField("chunks")),
                "{len} bytes of chunks"
            );
        }
    }

    /// Any well-formed block decodes to itself, and whatever still decodes
    /// near a valid encoding (a tag, length or chunk byte changed, bytes cut
    /// or appended) re-encodes to exactly those bytes.
    #[test]
    fn codec_laws() {
        keyhive_codec::laws::round_trip::<Content>();
        keyhive_codec::laws::canonical_near::<Content>();
    }

    #[test]
    fn small_content_round_trips_through_its_bytes() {
        bolero::check!()
            .with_generator(keyhive_codec::laws::arbitrary::<(
                Vec<u8>,
                [u8; 32],
                [u8; 32],
            )>())
            .for_each(|(plaintext, content_ref, doc_seed)| {
                let doc = Identifier::from(&SigningKey::from_bytes(doc_seed));
                let content: Content = EncryptedContent::encrypt(
                    &key(1),
                    doc,
                    *content_ref,
                    PredecessorRefs::digest(&[]),
                    [4; 32].into(),
                    [5; 32].into(),
                    &[],
                    &PaddedBody::unchecked(plaintext),
                )
                .expect("encrypts");
                let read = Content::decode(content.encode().as_bytes()).expect("decodes");
                assert_eq!(read.try_decrypt(&key(1), doc).as_deref(), Ok(plaintext));
            });
    }

    #[test]
    fn the_predecessor_digest_hashes_the_refs_in_ascending_order() {
        assert_eq!(
            PredecessorRefs::digest(&[[7u8; 32], [3; 32]])
                .raw
                .to_hex()
                .as_str(),
            "f7e5bf5486ee0006ccd8280bb1f93abb14c29172b7eb3123d69f8cffae807041"
        );
    }

    #[test]
    fn a_repeated_predecessor_is_hashed_once() {
        assert_eq!(
            PredecessorRefs::digest(&[[3u8; 32], [3; 32]]),
            PredecessorRefs::digest(&[[3u8; 32]])
        );
    }

    /// Pins the chunk layer: a change here changes every ciphertext. It
    /// encrypts raw bytes, so it does not cover the padding, which
    /// `padding::tests::the_padding_is_the_marker_then_zeros` pins. The
    /// predecessor digest is BLAKE3 over `"KH" ‖ 'H' ‖ 0x00 ‖ count ‖ refs`,
    /// with each distinct ref once, sorted.
    #[test]
    fn known_answer() {
        let content = encrypt(b"keyhive");
        assert_eq!(
            blake3::hash(content.encode().as_bytes()).to_hex().as_str(),
            "993e18b2e6c7a7249022235c217b050b8a2b141fbb1a4d66d7d111866ae7bfc2"
        );
        assert_eq!(
            PredecessorRefs::digest(&[[3u8; 32]]).raw.to_hex().as_str(),
            "55450d263093c72d5367b8002c03f45eabcb4096e3e3344b3d628df936039a4e"
        );
    }
}
