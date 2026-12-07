//! A store for encrypted content plus some metadata.

pub mod memory;

use self::memory::MemoryCiphertextStore;
use crate::{
    ancestor_key::AncestorKey,
    application_secret::GroupSecretOrigin,
    encrypted::EncryptedContent,
    envelope::{Envelope, MalformedBody, OpenEnvelopeError},
    reference::ContentRef,
};
use dupe::Dupe;
use future_form::{future_form, FutureForm, Local, Sendable};
use futures::lock::Mutex;
use keyhive_codec::{
    error::DecodeError,
    traits::{Decode, Encode},
};
use keyhive_crypto::{digest::Digest, symmetric_key::SymmetricKey, verifying_key::VerifyingKey};
use std::{
    boxed::Box,
    collections::{HashMap, HashSet},
    convert::Infallible,
    fmt,
    fmt::{Debug, Display},
    sync::Arc,
    vec,
    vec::Vec,
};
use thiserror::Error;

/// An async storage interface for ciphertexts.
///
/// The `F: FutureForm` parameter determines whether the returned
/// futures are `Send` ([`Sendable`]) or
/// `!Send` ([`Local`]).
///
/// This includes functionality for "causal decryption":
/// the ability to decrypt a set of causally-related ciphertexts.
/// See [`try_causal_decrypt`][CiphertextStoreExt::try_causal_decrypt] for more information.
///
/// The `get_ciphertext` method generally fails on items that have already been decrypted.
/// This is generally accomplished by either removing the decrypted values from the store,
/// or — more commonly — by tracking which values have been decrypted and simply not
/// hitting the backing store on requests for those IDs.
pub trait CiphertextStore<F: FutureForm, Cr: ContentRef, T>: Sized {
    type GetCiphertextError: Debug + Display;
    type MarkDecryptedError: Debug + Display;

    fn get_ciphertext<'a>(
        &'a self,
        id: &'a Cr,
    ) -> F::Future<'a, Result<Option<Arc<EncryptedContent<T, Cr>>>, Self::GetCiphertextError>>;

    fn get_ciphertext_by_group_secret_origin<'a>(
        &'a self,
        origin: &'a Digest<GroupSecretOrigin>,
    ) -> F::Future<'a, Result<Vec<Arc<EncryptedContent<T, Cr>>>, Self::GetCiphertextError>>;

    fn mark_decrypted<'a>(
        &'a self,
        id: &'a Cr,
    ) -> F::Future<'a, Result<(), Self::MarkDecryptedError>>;
}

/// Extension trait providing [`try_causal_decrypt`] and
/// [`try_causal_decrypt_from_keys`] for all [`CiphertextStore`]
/// implementations.
///
/// This is a separate trait because the default method body uses
/// `F::from_future(async { ... })` which requires concrete `F`
/// (either [`Sendable`] or [`Local`]). The `#[future_form]` macro
/// stamps out both variants via a blanket impl.
///
/// Neither method stores the keys it finds. They are in the returned state's
/// [`keys`][CausalDecryptionState::keys]. A caller that will later write
/// content referring to these blocks as predecessors has to store them itself.
///
/// [`try_causal_decrypt`]: CiphertextStoreExt::try_causal_decrypt
/// [`try_causal_decrypt_from_keys`]: CiphertextStoreExt::try_causal_decrypt_from_keys
/// [`Sendable`]: future_form::Sendable
/// [`Local`]: future_form::Local
pub trait CiphertextStoreExt<F: FutureForm, Cr: ContentRef, T>: CiphertextStore<F, Cr, T> {
    /// Recursively decrypts a set of causally-related ciphertexts.
    ///
    /// Consider the causally encrypted graph in [`Envelope`]'s documentation.
    ///
    /// By passing in the entrypoint, further keys are discovered, and can be pulled out
    /// the store, which contain more keys and references, and so on.
    ///
    /// It is normal for this to stop decryption if it encounters an already-decrypted
    /// ciphertext. There is no reason to decrypt it again if you already have the plaintext.
    ///
    /// If the store fails to fetch an ancestor that a block lists, the ancestor is reported
    /// in [`cannot`][CausalDecryptionError::cannot] and, with the key the block listed for
    /// it, in [`next`][CausalDecryptionState::next], so a later walk can retry it. The block
    /// itself is still read.
    fn try_causal_decrypt<'a>(
        &'a self,
        doc_id: VerifyingKey,
        to_decrypt: &'a mut Vec<(Arc<EncryptedContent<T, Cr>>, SymmetricKey)>,
    ) -> F::Future<'a, Result<CausalDecryptionState<Cr, T>, CausalDecryptionError<F, Cr, T, Self>>>
    where
        T: Clone + Encode + Decode;

    /// Causally decrypts content whose keys are already known (either the
    /// ancestors an opened [`Envelope`] lists or the
    /// [`next`][CausalDecryptionState::next] of an earlier decryption).
    ///
    /// Everything in `start` is fetched from this store and decrypted with its
    /// key, then the traversal continues as in
    /// [`try_causal_decrypt`][CiphertextStoreExt::try_causal_decrypt].
    /// Anything in `start` the store does not contain is placed in the returned
    /// state's [`next`][CausalDecryptionState::next], with its key, so a later
    /// call can start from it.
    ///
    /// If any block cannot be fetched, decrypted or marked decrypted, or its
    /// body is not an envelope whose payload decodes as `T`, returns [`CausalDecryptionError`] with
    /// the reason in its [`cannot`][CausalDecryptionError::cannot] and the
    /// state in its [`progress`][CausalDecryptionError::progress]. A failure
    /// to fetch an ancestor of `start` is listed under the block that listed
    /// it, and that ancestor's key is not kept.
    fn try_causal_decrypt_from_keys<'a>(
        &'a self,
        doc_id: VerifyingKey,
        start: &'a [(Cr, SymmetricKey)],
    ) -> F::Future<'a, Result<CausalDecryptionState<Cr, T>, CausalDecryptionError<F, Cr, T, Self>>>
    where
        T: Clone + Encode + Decode + 'a;
}

#[future_form(
    Sendable where
        S: Send + Sync,
        Cr: Send + Sync,
        T: Send + Sync,
        S::GetCiphertextError: Send,
        S::MarkDecryptedError: Send,
    Local
)]
impl<F: FutureForm, Cr: ContentRef, T, S: CiphertextStore<F, Cr, T>> CiphertextStoreExt<F, Cr, T>
    for S
{
    fn try_causal_decrypt<'a>(
        &'a self,
        doc_id: VerifyingKey,
        to_decrypt: &'a mut Vec<(Arc<EncryptedContent<T, Cr>>, SymmetricKey)>,
    ) -> F::Future<'a, Result<CausalDecryptionState<Cr, T>, CausalDecryptionError<F, Cr, T, Self>>>
    where
        T: Clone + Encode + Decode,
    {
        F::from_future(async move {
            let mut progress = CausalDecryptionState::new();
            let mut cannot: HashMap<Cr, ErrorReason<F, Cr, T, Self>> = HashMap::new();
            let mut seen = HashSet::new();

            while let Some((ciphertext, key)) = to_decrypt.pop() {
                if !seen.insert(ciphertext.content_ref.clone()) {
                    continue;
                }

                let content_ref = ciphertext.content_ref.clone();

                let opened = match Envelope::<Cr, Vec<u8>>::open(&ciphertext, &key, doc_id.clone())
                {
                    Ok((envelope, opened_by)) => T::decode(&envelope.plaintext)
                        .map(|plaintext| (plaintext, envelope.ancestors, opened_by))
                        .map_err(ErrorReason::DeserializationFailed),
                    Err(OpenEnvelopeError::Decrypt(_)) => Err(ErrorReason::DecryptionFailed(key)),
                    Err(OpenEnvelopeError::Malformed(e)) => Err(ErrorReason::MalformedBody(e)),
                };
                let (plaintext, ancestors, opened_by) = match opened {
                    Ok(opened) => opened,
                    Err(reason) => {
                        seen.remove(&content_ref);
                        cannot.insert(content_ref, reason);
                        continue;
                    }
                };
                for (ancestor_ref, ancestor_key) in ancestors {
                    match self.get_ciphertext(&ancestor_ref).await {
                        Err(e) => {
                            cannot.insert(ancestor_ref.clone(), ErrorReason::GetCiphertextError(e));
                            progress.next.insert(ancestor_ref, ancestor_key);
                        }
                        Ok(None) => {
                            progress.next.insert(ancestor_ref, ancestor_key);
                        }
                        Ok(Some(ancestor)) => {
                            to_decrypt.push((ancestor.dupe(), ancestor_key));
                        }
                    }
                }

                progress.keys.insert(content_ref.clone(), opened_by);
                progress.complete.push((content_ref, plaintext));
            }

            for id in progress.complete.iter().map(|(id, _)| id) {
                if let Err(e) = self.mark_decrypted(id).await {
                    cannot.insert(id.clone(), ErrorReason::MarkDecryptedError(e));
                };
            }

            if cannot.is_empty() {
                Ok(progress)
            } else {
                Err(CausalDecryptionError {
                    cannot,
                    progress: Box::new(progress),
                })
            }
        })
    }

    fn try_causal_decrypt_from_keys<'a>(
        &'a self,
        doc_id: VerifyingKey,
        start: &'a [(Cr, SymmetricKey)],
    ) -> F::Future<'a, Result<CausalDecryptionState<Cr, T>, CausalDecryptionError<F, Cr, T, Self>>>
    where
        T: Clone + Encode + Decode + 'a,
    {
        F::from_future(async move {
            let mut to_decrypt = vec![];
            let mut not_served = HashMap::new();
            let mut cannot = HashMap::new();
            for (content_ref, key) in start {
                match self.get_ciphertext(content_ref).await {
                    Ok(Some(encrypted)) => to_decrypt.push((encrypted, key.clone())),
                    Ok(None) => {
                        not_served.insert(content_ref.clone(), key.clone());
                    }
                    Err(e) => {
                        cannot.insert(content_ref.clone(), ErrorReason::GetCiphertextError(e));
                    }
                }
            }

            let (mut progress, causal_decrypt_cannot) =
                match self.try_causal_decrypt(doc_id, &mut to_decrypt).await {
                    Ok(progress) => (progress, HashMap::new()),
                    Err(err) => (*err.progress, err.cannot),
                };
            progress.next.extend(not_served);
            cannot.extend(causal_decrypt_cannot);
            if cannot.is_empty() {
                Ok(progress)
            } else {
                Err(CausalDecryptionError {
                    cannot,
                    progress: Box::new(progress),
                })
            }
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct CausalDecryptionState<Cr: ContentRef, T> {
    /// Each block read, with its payload.
    pub complete: Vec<(Cr, T)>,

    /// The key that opened each block in `complete`.
    pub keys: HashMap<Cr, AncestorKey<Cr>>,

    /// Blocks the store did not have, each with the key an envelope listed
    /// for it, which has not been checked.
    pub next: HashMap<Cr, SymmetricKey>,
}

impl<T, Cr: ContentRef> CausalDecryptionState<Cr, T> {
    pub fn new() -> Self {
        CausalDecryptionState {
            complete: vec![],
            keys: HashMap::new(),
            next: HashMap::new(),
        }
    }
}

#[future_form(Sendable where C: Send + Sync, Cr: Send + Sync, T: Send, Local)]
impl<F: FutureForm, Cr: ContentRef + 'static, T: 'static, C: CiphertextStore<F, Cr, T>>
    CiphertextStore<F, Cr, T> for Arc<Mutex<C>>
where
    C::GetCiphertextError: 'static,
    C::MarkDecryptedError: 'static,
{
    type GetCiphertextError = C::GetCiphertextError;
    type MarkDecryptedError = C::MarkDecryptedError;

    fn get_ciphertext<'a>(
        &'a self,
        cr: &'a Cr,
    ) -> F::Future<'a, Result<Option<Arc<EncryptedContent<T, Cr>>>, Self::GetCiphertextError>> {
        F::from_future(async move {
            let locked = self.lock().await;
            locked.get_ciphertext(cr).await
        })
    }

    fn get_ciphertext_by_group_secret_origin<'a>(
        &'a self,
        origin: &'a Digest<GroupSecretOrigin>,
    ) -> F::Future<'a, Result<Vec<Arc<EncryptedContent<T, Cr>>>, Self::GetCiphertextError>> {
        F::from_future(async move {
            let locked = self.lock().await;
            locked.get_ciphertext_by_group_secret_origin(origin).await
        })
    }

    fn mark_decrypted<'a>(
        &'a self,
        content_ref: &'a Cr,
    ) -> F::Future<'a, Result<(), Self::MarkDecryptedError>> {
        F::from_future(async move {
            let locked = self.lock().await;
            locked.mark_decrypted(content_ref).await
        })
    }
}

#[future_form(Sendable where Cr: Send + Sync, T: Send + Sync, Local)]
impl<F: FutureForm, T: Clone + 'static, Cr: ContentRef + 'static> CiphertextStore<F, Cr, T>
    for MemoryCiphertextStore<Cr, T>
{
    type GetCiphertextError = Infallible;
    type MarkDecryptedError = Infallible;

    fn get_ciphertext<'a>(
        &'a self,
        cr: &'a Cr,
    ) -> F::Future<'a, Result<Option<Arc<EncryptedContent<T, Cr>>>, Infallible>> {
        F::from_future(async move { Ok(self.get_by_content_ref(cr).await) })
    }

    fn get_ciphertext_by_group_secret_origin<'a>(
        &'a self,
        origin: &'a Digest<GroupSecretOrigin>,
    ) -> F::Future<'a, Result<Vec<Arc<EncryptedContent<T, Cr>>>, Infallible>> {
        F::from_future(async move { Ok(self.get_by_group_secret_origin(origin).await) })
    }

    fn mark_decrypted<'a>(&'a self, content_ref: &'a Cr) -> F::Future<'a, Result<(), Infallible>> {
        F::from_future(async move {
            self.remove_all(content_ref).await;
            Ok(())
        })
    }
}

#[derive(Debug, Error)]
pub struct CausalDecryptionError<F: FutureForm, Cr: ContentRef, T, S: CiphertextStore<F, Cr, T>> {
    pub cannot: HashMap<Cr, ErrorReason<F, Cr, T, S>>,
    /// Boxed because `CausalDecryptionState` contains three collections,
    /// which would make the error large.
    pub progress: Box<CausalDecryptionState<Cr, T>>,
}

impl<F: FutureForm, Cr: ContentRef + Debug, T: Debug, S: CiphertextStore<F, Cr, T>> Display
    for CausalDecryptionError<F, Cr, T, S>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let x = self.cannot.iter().collect::<Vec<_>>();
        write!(f, "CausalDecryptionError({:?})", x)
    }
}

#[derive(Error)]
pub enum ErrorReason<F: FutureForm, Cr: ContentRef, T, S: CiphertextStore<F, Cr, T>> {
    #[error("GetCiphertextError: {0}")]
    GetCiphertextError(S::GetCiphertextError),

    #[error("MarkDecryptedError: {0}")]
    MarkDecryptedError(S::MarkDecryptedError),

    #[error(transparent)]
    DeserializationFailed(#[from] DecodeError),

    #[error(transparent)]
    MalformedBody(#[from] MalformedBody),

    #[error("Decryption failed")]
    DecryptionFailed(SymmetricKey),

    #[error("Cannot find ciphertext for ref")]
    CannotFindCiphertext(Cr),
}

/// Written by hand so `F`, `T` and `S` need not be `Debug`; the type of every
/// field already is, and the key in `DecryptionFailed` prints redacted.
impl<F: FutureForm, Cr: ContentRef, T, S: CiphertextStore<F, Cr, T>> Debug
    for ErrorReason<F, Cr, T, S>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GetCiphertextError(e) => f.debug_tuple("GetCiphertextError").field(e).finish(),
            Self::MarkDecryptedError(e) => f.debug_tuple("MarkDecryptedError").field(e).finish(),
            Self::DeserializationFailed(e) => {
                f.debug_tuple("DeserializationFailed").field(e).finish()
            }
            Self::MalformedBody(e) => f.debug_tuple("MalformedBody").field(e).finish(),
            Self::DecryptionFailed(key) => f.debug_tuple("DecryptionFailed").field(key).finish(),
            Self::CannotFindCiphertext(content_ref) => f
                .debug_tuple("CannotFindCiphertext")
                .field(content_ref)
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{application_secret::GroupSecret, encrypted::PredecessorRefs, padding::PaddedBody};
    use alloc::collections::BTreeMap;
    use keyhive_crypto::share_key::ShareSecretKey;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use std::{
        marker::PhantomData,
        string::{String, ToString},
    };
    use testresult::TestResult;

    // Helper to disambiguate CiphertextStore form
    async fn get_ct<Cr: ContentRef + Send + Sync + 'static, T: Clone + Send + Sync + 'static>(
        store: &MemoryCiphertextStore<Cr, T>,
        id: &Cr,
    ) -> Result<Option<Arc<EncryptedContent<T, Cr>>>, Infallible> {
        CiphertextStore::<Sendable, Cr, T>::get_ciphertext(store, id).await
    }

    fn setup(
        plaintext: String,
        cref: [u8; 32],
        group_secret_origin_hash: Digest<GroupSecretOrigin>,
        ancestors: BTreeMap<[u8; 32], SymmetricKey>,
        doc_id: VerifyingKey,
        csprng: &mut UnwrapErr<SysRng>,
    ) -> (Arc<EncryptedContent<String, [u8; 32]>>, SymmetricKey) {
        let group_secret: GroupSecret = ShareSecretKey::generate(csprng).into();

        let envelope = Envelope {
            plaintext,
            ancestors,
        };
        encrypt_body(
            &envelope.padded_body(),
            cref,
            group_secret.digest(),
            group_secret_origin_hash,
            doc_id,
            csprng,
        )
    }

    /// Encrypts `body` as it is, whether or not it is a padded envelope.
    fn encrypt_body(
        body: &PaddedBody,
        cref: [u8; 32],
        group_secret_hash: Digest<GroupSecret>,
        group_secret_origin_hash: Digest<GroupSecretOrigin>,
        doc_id: VerifyingKey,
        csprng: &mut UnwrapErr<SysRng>,
    ) -> (Arc<EncryptedContent<String, [u8; 32]>>, SymmetricKey) {
        let key = SymmetricKey::generate(csprng);
        let encrypted = EncryptedContent::<String, [u8; 32]>::encrypt(
            &key,
            doc_id,
            cref,
            PredecessorRefs::digest(&[]),
            group_secret_hash,
            group_secret_origin_hash,
            body,
        )
        .expect("a fresh key encrypts");
        (Arc::new(encrypted), key)
    }

    #[tokio::test]
    async fn removing_a_ciphertext_returns_it_and_forgets_it() -> TestResult {
        let mut csprng = UnwrapErr(SysRng);
        let doc_id = VerifyingKey::from(&keyhive_crypto::signer::generate_signing_key(&mut csprng));
        let origin: Digest<GroupSecretOrigin> = [9u8; 32].into();
        let (one, _) = setup(
            "one".to_string(),
            [0; 32],
            origin,
            BTreeMap::new(),
            doc_id,
            &mut csprng,
        );
        let store = MemoryCiphertextStore::<[u8; 32], String>::new();
        store.insert(one.dupe()).await;
        assert_eq!(
            store.get_by_group_secret_origin(&origin).await,
            vec![one.dupe()]
        );

        assert_eq!(store.remove(&one.digest()).await, Some(one));
        assert_eq!(get_ct(&store, &[0; 32]).await, Ok(None));
        assert!(store.get_by_group_secret_origin(&origin).await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_hash_map_get_ciphertext() -> TestResult {
        test_utils::init_logging();

        let mut csprng = UnwrapErr(SysRng);
        let doc_id = VerifyingKey::from(&keyhive_crypto::signer::generate_signing_key(&mut csprng));
        let group_secret_origin_hash: Digest<GroupSecretOrigin> = Digest {
            raw: blake3::hash(b"PcsOp"),
            _phantom: PhantomData,
        };

        let one_ref = [0u8; 32];
        let two_ref = [1u8; 32];

        let (one, one_key) = setup(
            "one".to_string(),
            one_ref,
            group_secret_origin_hash,
            BTreeMap::new(),
            doc_id.clone(),
            &mut csprng,
        );

        let (two, _two_key) = setup(
            "two".to_string(),
            two_ref,
            group_secret_origin_hash,
            BTreeMap::from_iter([(one_ref, one_key)]),
            doc_id,
            &mut csprng,
        );

        let store = MemoryCiphertextStore::<[u8; 32], String>::new();
        store.insert(one.dupe()).await;
        store.insert(two.dupe()).await;

        assert_eq!(get_ct(&store, &one_ref).await, Ok(Some(one)));
        assert_eq!(get_ct(&store, &two_ref).await, Ok(Some(two)));

        Ok(())
    }

    /// An envelope that contains the wrong key for an ancestor does not open it.
    /// Decryption reports the ancestor instead of trusting the key.
    #[tokio::test]
    async fn a_wrong_ancestor_key_in_an_envelope_does_not_decrypt_the_ancestor() -> TestResult {
        let mut csprng = UnwrapErr(SysRng);
        let doc_id = VerifyingKey::from(&keyhive_crypto::signer::generate_signing_key(&mut csprng));
        let origin: Digest<GroupSecretOrigin> = [9u8; 32].into();
        let (one_ref, two_ref) = ([0u8; 32], [1u8; 32]);
        let wrong_key = SymmetricKey::generate(&mut csprng);

        let (one, _one_key) = setup(
            "one".to_string(),
            one_ref,
            origin,
            BTreeMap::new(),
            doc_id.clone(),
            &mut csprng,
        );
        let (two, two_key) = setup(
            "two".to_string(),
            two_ref,
            origin,
            BTreeMap::from_iter([(one_ref, wrong_key.clone())]),
            doc_id.clone(),
            &mut csprng,
        );
        let store = MemoryCiphertextStore::<[u8; 32], String>::new();
        store.insert(one).await;
        store.insert(two.dupe()).await;

        let mut to_decrypt = vec![(two, two_key)];
        let Err(err) = CiphertextStoreExt::<Sendable, _, _>::try_causal_decrypt(
            &store,
            doc_id,
            &mut to_decrypt,
        )
        .await
        else {
            panic!("the ancestor decrypted under the wrong key");
        };
        assert!(matches!(
            err.cannot.get(&one_ref),
            Some(ErrorReason::DecryptionFailed(key)) if *key == wrong_key
        ));
        assert_eq!(err.progress.complete, vec![(two_ref, "two".to_string())]);
        Ok(())
    }

    #[tokio::test]
    async fn a_causal_decrypt_from_known_keys_reads_each_start_or_reports_why_not() -> TestResult {
        let mut csprng = UnwrapErr(SysRng);
        let doc_id = VerifyingKey::from(&keyhive_crypto::signer::generate_signing_key(&mut csprng));
        let origin: Digest<GroupSecretOrigin> = [9u8; 32].into();
        let (parent_ref, read_ref, absent_ref, refused_ref) =
            ([0u8; 32], [1u8; 32], [2u8; 32], [3u8; 32]);
        let (parent_key, absent_key, wrong_key) = (
            SymmetricKey::generate(&mut csprng),
            SymmetricKey::generate(&mut csprng),
            SymmetricKey::generate(&mut csprng),
        );
        let (read, read_key) = setup(
            "read".to_string(),
            read_ref,
            origin,
            BTreeMap::from_iter([(parent_ref, parent_key.clone())]),
            doc_id.clone(),
            &mut csprng,
        );
        let (refused, _) = setup(
            "refused".to_string(),
            refused_ref,
            origin,
            BTreeMap::new(),
            doc_id.clone(),
            &mut csprng,
        );
        let store = MemoryCiphertextStore::<[u8; 32], String>::new();
        store.insert(read).await;
        store.insert(refused).await;

        let start = [
            (read_ref, read_key),
            (absent_ref, absent_key.clone()),
            (refused_ref, wrong_key.clone()),
        ];
        let Err(err) = CiphertextStoreExt::<Sendable, _, _>::try_causal_decrypt_from_keys(
            &store, doc_id, &start,
        )
        .await
        else {
            panic!("the block under the wrong key decrypted");
        };
        assert_eq!(err.progress.complete, vec![(read_ref, "read".to_string())]);
        assert_eq!(
            err.progress.next,
            HashMap::from_iter([(parent_ref, parent_key), (absent_ref, absent_key)])
        );
        assert!(matches!(
            err.cannot.get(&refused_ref),
            Some(ErrorReason::DecryptionFailed(key)) if *key == wrong_key
        ));
        assert_eq!(err.cannot.len(), 1);
        Ok(())
    }

    /// A body that decrypts but that no writer produces is reported as
    /// malformed, for its padding or for what precedes it, not as a payload
    /// that failed to decode.
    #[tokio::test]
    async fn a_malformed_body_is_reported_as_malformed() -> TestResult {
        let mut csprng = UnwrapErr(SysRng);
        let doc_id = VerifyingKey::from(&keyhive_crypto::signer::generate_signing_key(&mut csprng));
        let group_secret: GroupSecret = ShareSecretKey::generate(&mut csprng).into();
        let origin: Digest<GroupSecretOrigin> = [9u8; 32].into();
        let (unpadded_ref, not_envelope_ref) = ([0u8; 32], [1u8; 32]);
        let envelope = Envelope {
            plaintext: "hi".to_string(),
            ancestors: BTreeMap::<[u8; 32], SymmetricKey>::new(),
        };
        let (unpadded, unpadded_key) = encrypt_body(
            &PaddedBody::unchecked(&envelope.encode_zeroizing()),
            unpadded_ref,
            group_secret.digest(),
            origin,
            doc_id.clone(),
            &mut csprng,
        );
        // A count of one ancestor, with no ancestor after it.
        let (not_envelope, not_envelope_key) = encrypt_body(
            &PaddedBody::pad(&[1]),
            not_envelope_ref,
            group_secret.digest(),
            origin,
            doc_id.clone(),
            &mut csprng,
        );
        let store = MemoryCiphertextStore::<[u8; 32], String>::new();
        store.insert(unpadded).await;
        store.insert(not_envelope).await;

        let Err(err) = CiphertextStoreExt::<Sendable, _, _>::try_causal_decrypt_from_keys(
            &store,
            doc_id,
            &[
                (unpadded_ref, unpadded_key),
                (not_envelope_ref, not_envelope_key),
            ],
        )
        .await
        else {
            panic!("a malformed body opened");
        };
        assert!(matches!(
            err.cannot.get(&unpadded_ref),
            Some(ErrorReason::MalformedBody(MalformedBody::Padding(_)))
        ));
        assert!(matches!(
            err.cannot.get(&not_envelope_ref),
            Some(ErrorReason::MalformedBody(MalformedBody::Envelope(_)))
        ));
        assert!(err.progress.complete.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn a_causal_decrypt_from_known_keys_that_reads_every_start_is_ok() -> TestResult {
        let mut csprng = UnwrapErr(SysRng);
        let doc_id = VerifyingKey::from(&keyhive_crypto::signer::generate_signing_key(&mut csprng));
        let (only, only_key) = setup(
            "only".to_string(),
            [0u8; 32],
            [9u8; 32].into(),
            BTreeMap::new(),
            doc_id.clone(),
            &mut csprng,
        );
        let store = MemoryCiphertextStore::<[u8; 32], String>::new();
        store.insert(only).await;

        let read = CiphertextStoreExt::<Sendable, _, _>::try_causal_decrypt_from_keys(
            &store,
            doc_id,
            &[([0u8; 32], only_key)],
        )
        .await
        .expect("every start is read");
        assert_eq!(read.complete, vec![([0u8; 32], "only".to_string())]);
        Ok(())
    }

    struct FailsToFetch {
        inner: MemoryCiphertextStore<[u8; 32], String>,
        unavailable: [u8; 32],
        fetches: std::sync::atomic::AtomicUsize,
    }

    impl CiphertextStore<Sendable, [u8; 32], String> for FailsToFetch {
        type GetCiphertextError = &'static str;
        type MarkDecryptedError = Infallible;

        fn get_ciphertext<'a>(
            &'a self,
            id: &'a [u8; 32],
        ) -> <Sendable as FutureForm>::Future<
            'a,
            Result<Option<Arc<EncryptedContent<String, [u8; 32]>>>, &'static str>,
        > {
            Sendable::from_future(async move {
                // Failing every fetch after the tenth ends a walk that would
                // otherwise revisit blocks forever, so a regression fails
                // instead of hanging.
                let fetched = self
                    .fetches
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if *id == self.unavailable || fetched >= 10 {
                    return Err("unavailable");
                }
                Ok(self.inner.get_by_content_ref(id).await)
            })
        }

        fn get_ciphertext_by_group_secret_origin<'a>(
            &'a self,
            _: &'a Digest<GroupSecretOrigin>,
        ) -> <Sendable as FutureForm>::Future<
            'a,
            Result<Vec<Arc<EncryptedContent<String, [u8; 32]>>>, &'static str>,
        > {
            Sendable::from_future(async { Ok(Vec::new()) })
        }

        fn mark_decrypted<'a>(
            &'a self,
            _: &'a [u8; 32],
        ) -> <Sendable as FutureForm>::Future<'a, Result<(), Infallible>> {
            Sendable::from_future(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn an_ancestor_that_cannot_be_fetched_is_kept_for_a_retry_and_its_block_read_once(
    ) -> TestResult {
        let mut csprng = UnwrapErr(SysRng);
        let doc_id = VerifyingKey::from(&keyhive_crypto::signer::generate_signing_key(&mut csprng));
        let (block_ref, unavailable_ref) = ([0u8; 32], [1u8; 32]);
        let key = SymmetricKey::generate(&mut csprng);
        let group_secret: GroupSecret = ShareSecretKey::generate(&mut csprng).into();
        let envelope = Envelope {
            plaintext: "a".to_string(),
            ancestors: BTreeMap::from_iter([
                (block_ref, key.clone()),
                (unavailable_ref, SymmetricKey::generate(&mut csprng)),
            ]),
        };
        let block = Arc::new(
            EncryptedContent::<String, [u8; 32]>::encrypt(
                &key,
                doc_id.clone(),
                block_ref,
                PredecessorRefs::digest(&[]),
                group_secret.digest(),
                [9u8; 32].into(),
                &envelope.padded_body(),
            )
            .expect("a fresh key encrypts"),
        );
        let store = FailsToFetch {
            inner: MemoryCiphertextStore::new(),
            unavailable: unavailable_ref,
            fetches: Default::default(),
        };
        store.inner.insert(block.dupe()).await;

        let Err(err) = CiphertextStoreExt::<Sendable, _, _>::try_causal_decrypt(
            &store,
            doc_id,
            &mut vec![(block, key)],
        )
        .await
        else {
            panic!("the walk succeeded although an ancestor could not be fetched");
        };
        assert_eq!(err.progress.complete, vec![(block_ref, "a".to_string())]);
        assert_eq!(
            err.progress.next.keys().collect::<Vec<_>>(),
            [&unavailable_ref]
        );
        assert_eq!(err.cannot.len(), 1);
        assert!(matches!(
            err.cannot.get(&unavailable_ref),
            Some(ErrorReason::GetCiphertextError("unavailable"))
        ));
        assert_eq!(store.fetches.into_inner(), 2);
        Ok(())
    }
}
