//! Local-first access control and end-to-end encryption.
//!
//! [`Keyhive`] is the entry point: one replica of one identity. It manages
//! who may read, edit and administer documents and groups (through the
//! [`keyline`] authority graph), agrees a key with each document's readers
//! ([`beekem`]), and encrypts and decrypts content ([`keyhive_content`]).
//!
//! `Keyhive` forwards to [`KeyhiveCore`],
//! the replica's protocol state. The split leaves room for what a replica does
//! across more than one core, such as reading public contexts;
//! [`Keyhive::core`] reaches the core directly.
//!
//! This crate is the only dependency an application needs. The types
//! `Keyhive`'s methods take and return are at the crate root ([`DocumentId`],
//! [`Power`], [`ContactCard`], …), and their errors in [`error`]. Everything
//! else is reached through the re-exported crates ([`keyline`],
//! [`keyhive_crypto`], …), which are the versions `Keyhive` is built against.
//!
//! # Example
//!
//! [`MemoryKeyhive`] keeps everything in memory:
//!
//! ```
//! # tokio_test::block_on(async {
//! use keyhive::{
//!     keyhive_content::store::memory::MemoryCiphertextStore,
//!     keyhive_core::listener::no_listener::NoListener,
//!     keyhive_crypto::signer::memory::MemorySigner,
//!     keyline_memory::MemoryKeyline,
//!     MemoryKeyhive,
//! };
//! use rand::{rand_core::UnwrapErr, rngs::SysRng};
//!
//! let hive = MemoryKeyhive::generate(
//!     MemorySigner::generate(&mut UnwrapErr(SysRng)),
//!     MemoryCiphertextStore::new(),
//!     NoListener,
//!     MemoryKeyline::new(),
//!     UnwrapErr(SysRng),
//! )
//! .await?;
//!
//! let doc = hive.generate_doc(vec![], nonempty::nonempty![[0; 32]]).await?;
//! let written = hive
//!     .try_encrypt_content(doc.clone(), &[1; 32], &[], b"hello")
//!     .await?;
//! let read = hive
//!     .try_decrypt_content(doc, written.encrypted_content())
//!     .await?;
//! assert_eq!(read.plaintext, b"hello");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! # }).unwrap();
//! ```

#![warn(missing_docs, unreachable_pub)]

pub use beekem;
pub use keyhive_codec;
pub use keyhive_content;
pub use keyhive_core;
pub use keyhive_crypto;
pub use keyline;
pub use keyline_memory;

pub use keyhive_content::{
    encrypted::EncryptedContent, envelope::Envelope, reference::ContentRef,
    store::CausalDecryptionState,
};
pub use keyhive_core::{
    archive::Archive,
    contact_card::ContactCard,
    content::heads::ContentHeads,
    event::{static_event::StaticEvent, Event},
    principal::{
        document::{id::DocumentId, Document, EncryptedContentWithUpdate},
        group::{id::GroupId, Group},
        individual::{id::IndividualId, Individual, IndividualState},
        membered::id::MemberedId,
        Principal,
    },
    stats::Stats,
    update::{AddMemberUpdate, AddMembersUpdate, RevokeMemberUpdate},
};
pub use keyhive_crypto::{
    identifier::Identifier, share_key::ShareKey, symmetric_key::SymmetricKey, verified::Verified,
};
pub use keyline::{delegation::Delegation, power::Power};

/// The errors [`Keyhive`]'s methods return.
pub mod error {
    pub use keyhive_content::store::CausalDecryptionError;
    pub use keyhive_core::{
        certificate::KeylineStorageError,
        error::not_found::NotFound,
        keyhive::{
            CausalDecryptError, EncryptContentError, GenerateGroupError, ReceiveCertificateError,
            ReceiveCgkaOpError, ReceiveStaticEventError, TryFromArchiveError,
        },
        principal::{
            active::ImportPrekeySecretsError,
            document::{AddMemberError, DecryptError, EncryptError, GenerateDocError},
            group::RevokeMemberError,
            individual::ReceivePrekeyOpError,
        },
    };
    pub use keyhive_crypto::verified::SignError;
}

use beekem::{keys::LeafKeyPair, operation::CgkaOperation, pcs_key::PcsKey};
use dupe::Dupe;
use error::{
    AddMemberError, CausalDecryptError, CausalDecryptionError, DecryptError, EncryptContentError,
    EncryptError, GenerateDocError, GenerateGroupError, ImportPrekeySecretsError,
    KeylineStorageError, NotFound, ReceiveCertificateError, ReceiveCgkaOpError,
    ReceivePrekeyOpError, ReceiveStaticEventError, RevokeMemberError, SignError,
    TryFromArchiveError,
};
use future_form::{FutureForm, Sendable};
use futures::lock::Mutex;
use keyhive_codec::traits::{Decode, Encode};
use keyhive_content::store::{memory::MemoryCiphertextStore, CiphertextStore, CiphertextStoreExt};
use keyhive_core::{
    all_agent_events::{AllAgentEvents, EventDigest},
    keyhive::KeyhiveCore,
    listener::{membership::MembershipListener, no_listener::NoListener},
    principal::individual::op::{add_key::AddKeyOp, rotate_key::RotateKeyOp},
};
use keyhive_crypto::{
    bytes::Bytes,
    digest::Digest,
    signer::{async_signer::AsyncSigner, memory::MemorySigner},
    verified,
};
use keyline::{certificate::Certificate, contract::Keyline};
use keyline_memory::MemoryKeyline;
use nonempty::NonEmpty;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    sync::Arc,
};
use zeroize::Zeroizing;

/// A Keyhive replica: the entry point for applications.
///
/// It holds a [`KeyhiveCore`] and forwards to it. Every operation an
/// application uses is a method here rather than reached through `Deref`, so
/// each one can later consult more than the one core (for example the hives
/// of public contexts) without callers bypassing it. [`Keyhive::core`]
/// reaches the core directly, for what this type does not expose.
///
/// Cloning is cheap: the core is a reference-counted handle, and clones share
/// state.
pub struct Keyhive<
    F: FutureForm,
    S: AsyncSigner<F> + Clone,
    T: ContentRef,
    P: Decode,
    C: CiphertextStore<F, T, P> + CiphertextStoreExt<F, T, P> + Clone,
    L: MembershipListener<F, T>,
    R: rand::CryptoRng,
    K: Keyline<F, RetentionWatermark = ContentHeads<T>>,
> {
    core: KeyhiveCore<F, S, T, P, C, L, R, K>,
}

impl<
        F: FutureForm,
        S: AsyncSigner<F> + Clone,
        T: ContentRef,
        P: Decode,
        C: CiphertextStore<F, T, P> + CiphertextStoreExt<F, T, P> + Clone,
        L: MembershipListener<F, T>,
        R: rand::CryptoRng,
        K: Keyline<F, RetentionWatermark = ContentHeads<T>>,
    > Keyhive<F, S, T, P, C, L, R, K>
where
    K::Error: Send + Sync + 'static,
{
    /// Wrap an existing core.
    pub fn from_core(core: KeyhiveCore<F, S, T, P, C, L, R, K>) -> Self {
        Self { core }
    }

    /// The core this façade forwards to. Operations on it see only this
    /// replica's own identity, not anything the façade adds.
    pub fn core(&self) -> &KeyhiveCore<F, S, T, P, C, L, R, K> {
        &self.core
    }

    /// Unwrap into the core.
    pub fn into_core(self) -> KeyhiveCore<F, S, T, P, C, L, R, K> {
        self.core
    }

    /// See [`KeyhiveCore::id`].
    pub fn id(&self) -> IndividualId {
        self.core.id()
    }

    /// A new replica with a fresh active individual.
    ///
    /// See [`KeyhiveCore::generate`].
    pub async fn generate(
        signer: S,
        ciphertext_store: C,
        event_listener: L,
        keyline: K,
        csprng: R,
    ) -> Result<Self, SignError> {
        KeyhiveCore::generate(signer, ciphertext_store, event_listener, keyline, csprng)
            .await
            .map(|core| Self { core })
    }

    /// Generate a group: the active individual and `coparents` are its admins, by root edges signed with a fresh key that is then discarded.
    ///
    /// See [`KeyhiveCore::generate_group`].
    pub async fn generate_group(
        &self,
        coparents: Vec<Identifier>,
    ) -> Result<GroupId, GenerateGroupError<K::Error>> {
        self.core.generate_group(coparents).await
    }

    /// Generate a document: root edges as for a group, and a CGKA group containing every reader they admit whose prekey operation this replica has.
    ///
    /// See [`KeyhiveCore::generate_doc`].
    pub async fn generate_doc(
        &self,
        coparents: Vec<Identifier>,
        initial_content_heads: NonEmpty<T>,
    ) -> Result<DocumentId, GenerateDocError<K::Error>> {
        self.core
            .generate_doc(coparents, initial_content_heads)
            .await
    }

    /// Generate a new contact card, rotating a prekey in the process.
    ///
    /// See [`KeyhiveCore::generate_contact_card`].
    pub async fn generate_contact_card(&self) -> Result<ContactCard, SignError> {
        self.core.generate_contact_card().await
    }

    /// See [`KeyhiveCore::get_existing_contact_card`].
    pub async fn get_existing_contact_card(&self) -> ContactCard {
        self.core.get_existing_contact_card().await
    }

    /// Receive `contact_card`, and report who it belongs to.
    ///
    /// See [`KeyhiveCore::receive_contact_card`].
    pub async fn receive_contact_card(
        &self,
        contact_card: &ContactCard,
    ) -> Result<IndividualId, ReceivePrekeyOpError> {
        self.core.receive_contact_card(contact_card).await
    }

    /// See [`KeyhiveCore::rotate_prekey`].
    pub async fn rotate_prekey(
        &self,
        prekey: ShareKey,
    ) -> Result<Verified<RotateKeyOp>, SignError> {
        self.core.rotate_prekey(prekey).await
    }

    /// See [`KeyhiveCore::expand_prekeys`].
    pub async fn expand_prekeys(&self) -> Result<Verified<AddKeyOp>, SignError> {
        self.core.expand_prekeys().await
    }

    /// Sign opaque bytes on behalf of an application, under [`Kind::BYTES`](keyhive_crypto::signable::Kind::BYTES).
    ///
    /// See [`KeyhiveCore::sign_bytes`].
    pub async fn sign_bytes(&self, bytes: Vec<u8>) -> Result<Verified<Bytes>, SignError> {
        self.core.sign_bytes(bytes).await
    }

    /// Add an individual to the table.
    ///
    /// See [`KeyhiveCore::register_individual`].
    pub async fn register_individual(&self, individual: IndividualState) -> bool {
        self.core.register_individual(individual).await
    }

    /// Delegate `to_add` `can` access to each of `resources`, inserting the delegations as one batch.
    ///
    /// See [`KeyhiveCore::add_member_to_each`].
    pub async fn add_member_to_each(
        &self,
        to_add: impl Into<Identifier>,
        resources: &[MemberedId],
        can: Power,
    ) -> Result<AddMembersUpdate, AddMemberError<K::Error>> {
        self.core.add_member_to_each(to_add, resources, can).await
    }

    /// Delegate `to_add` `can` access to `resource`.
    ///
    /// See [`KeyhiveCore::add_member`].
    pub async fn add_member(
        &self,
        to_add: impl Into<Identifier>,
        resource: impl Into<MemberedId>,
        can: Power,
    ) -> Result<AddMemberUpdate, AddMemberError<K::Error>> {
        self.core.add_member(to_add, resource, can).await
    }

    /// Revoke `to_revoke`'s membership in `resource`.
    ///
    /// See [`KeyhiveCore::revoke_member`].
    pub async fn revoke_member(
        &self,
        to_revoke: impl Into<Identifier>,
        retain_all_other_members: bool,
        resource: impl Into<MemberedId>,
    ) -> Result<RevokeMemberUpdate<T>, RevokeMemberError<K::Error>> {
        self.core
            .revoke_member(to_revoke, retain_all_other_members, resource)
            .await
    }

    /// Whether this replica knows `id`: an individual (including itself), a document it holds, or another Keyline subject, such as a group or a document it only relays.
    ///
    /// See [`KeyhiveCore::has_agent`].
    pub async fn has_agent(&self, id: Identifier) -> Result<bool, KeylineStorageError<K::Error>> {
        self.core.has_agent(id).await
    }

    /// Record `heads` as `doc`'s current content heads: the watermark this replica's revocations record for the document.
    ///
    /// See [`KeyhiveCore::set_content_heads`].
    pub async fn set_content_heads<I: IntoIterator<Item = T>>(
        &self,
        doc: DocumentId,
        heads: I,
    ) -> Result<(), NotFound> {
        self.core.set_content_heads::<I>(doc, heads).await
    }

    /// Whether `doc` has a key for `content_ref`.
    ///
    /// See [`KeyhiveCore::has_key_for`].
    pub async fn has_key_for(&self, doc: DocumentId, content_ref: &T) -> bool {
        self.core.has_key_for(doc, content_ref).await
    }

    /// Encrypt `content` into `doc` after `pred_refs`, with the key this document has for each, from content it has written or read.
    ///
    /// See [`KeyhiveCore::try_encrypt_content`].
    pub async fn try_encrypt_content(
        &self,
        doc: DocumentId,
        content_ref: &T,
        pred_refs: &[T],
        content: &[u8],
    ) -> Result<EncryptedContentWithUpdate<T>, EncryptContentError<T>> {
        self.core
            .try_encrypt_content(doc, content_ref, pred_refs, content)
            .await
    }

    /// [`KeyhiveCore::try_encrypt_content`], also returning the application secret the content was encrypted under.
    ///
    /// See [`KeyhiveCore::try_encrypt_content_keyed`].
    pub async fn try_encrypt_content_keyed(
        &self,
        doc: DocumentId,
        content_ref: &T,
        pred_refs: &[T],
        content: &[u8],
    ) -> Result<(EncryptedContentWithUpdate<T>, SymmetricKey), EncryptContentError<T>> {
        self.core
            .try_encrypt_content_keyed(doc, content_ref, pred_refs, content)
            .await
    }

    /// The hash of `doc`'s current PCS key.
    ///
    /// See [`KeyhiveCore::try_pcs_key_hash`].
    pub async fn try_pcs_key_hash(&self, doc: DocumentId) -> Option<Digest<PcsKey>> {
        self.core.try_pcs_key_hash(doc).await
    }

    /// Traverse back over `store` from `start`, each entry a block's content ref and the key that opens it, as [`CiphertextStoreExt::try_causal_decrypt_from_keys`] does.
    ///
    /// See [`KeyhiveCore::try_causal_decrypt_from_keys`].
    pub async fn try_causal_decrypt_from_keys<G, Store, Q>(
        &self,
        doc: DocumentId,
        start: &[(T, SymmetricKey)],
        store: &Store,
    ) -> Result<CausalDecryptionState<T, Q>, CausalDecryptionError<G, T, Q, Store>>
    where
        G: FutureForm,
        Store: CiphertextStore<G, T, Q> + CiphertextStoreExt<G, T, Q>,
        Q: Clone + Encode + Decode,
    {
        self.core
            .try_causal_decrypt_from_keys::<G, Store, Q>(doc, start, store)
            .await
    }

    /// Decrypt `encrypted` out of `doc`.
    ///
    /// See [`KeyhiveCore::try_decrypt_content`].
    pub async fn try_decrypt_content(
        &self,
        doc: DocumentId,
        encrypted: &EncryptedContent<P, T>,
    ) -> Result<Envelope<T, Vec<u8>>, DecryptError> {
        self.core.try_decrypt_content(doc, encrypted).await
    }

    /// [`KeyhiveCore::try_decrypt_content`], also returning the application secret that was used.
    ///
    /// See [`KeyhiveCore::try_decrypt_content_keyed`].
    pub async fn try_decrypt_content_keyed(
        &self,
        doc: DocumentId,
        encrypted: &EncryptedContent<P, T>,
    ) -> Result<(Envelope<T, Vec<u8>>, SymmetricKey), DecryptError> {
        self.core.try_decrypt_content_keyed(doc, encrypted).await
    }

    /// Walk back from `encrypted` through the ancestors it lists.
    ///
    /// See [`KeyhiveCore::try_causal_decrypt_content`].
    pub async fn try_causal_decrypt_content(
        &self,
        doc: DocumentId,
        encrypted: &EncryptedContent<P, T>,
    ) -> Result<CausalDecryptionState<T, P>, CausalDecryptError<F, T, P, C>>
    where
        P: Encode + Clone,
    {
        self.core.try_causal_decrypt_content(doc, encrypted).await
    }

    /// Rotate this identity's key in `doc`'s CGKA group, after first issuing the CGKA operations this replica's certificates imply for the document.
    ///
    /// See [`KeyhiveCore::force_pcs_update`].
    pub async fn force_pcs_update(
        &self,
        doc: DocumentId,
    ) -> Result<(Verified<CgkaOperation>, LeafKeyPair), EncryptError> {
        self.core.force_pcs_update(doc).await
    }

    /// Every document the active individual reaches and at what access level.
    ///
    /// See [`KeyhiveCore::reachable_docs`].
    pub async fn reachable_docs(
        &self,
    ) -> Result<BTreeMap<DocumentId, Power>, KeylineStorageError<K::Error>> {
        self.core.reachable_docs().await
    }

    /// Like [`KeyhiveCore::reachable_docs`] but returning each document's handle instead of id.
    ///
    /// See [`KeyhiveCore::reachable_doc_handles`].
    pub async fn reachable_doc_handles(
        &self,
    ) -> Result<
        BTreeMap<DocumentId, (Document<KeyhiveCore<F, S, T, P, C, L, R, K>>, Power)>,
        KeylineStorageError<K::Error>,
    > {
        self.core.reachable_doc_handles().await
    }

    /// Everyone who reaches `membered`, including through nested groups.
    ///
    /// See [`KeyhiveCore::reachable_members`].
    pub async fn reachable_members(
        &self,
        membered: impl Into<MemberedId>,
    ) -> Result<BTreeMap<Identifier, Power>, KeylineStorageError<K::Error>> {
        self.core.reachable_members(membered).await
    }

    /// The live delegations whose subject is `subject`: its direct members, each with the certificate that admits it.
    ///
    /// See [`KeyhiveCore::delegations_about`].
    pub async fn delegations_about(
        &self,
        subject: impl Into<Identifier>,
    ) -> Result<Vec<Arc<verified::Signed<Delegation>>>, KeylineStorageError<K::Error>> {
        self.core.delegations_about(subject).await
    }

    /// Everyone a delegation about `membered` once admitted, whose delegation was revoked, and who is no longer a member by any route; each at the best power a revoked delegation had named.
    ///
    /// See [`KeyhiveCore::revoked_members`].
    pub async fn revoked_members(
        &self,
        membered: impl Into<MemberedId>,
    ) -> Result<BTreeMap<Identifier, Power>, KeylineStorageError<K::Error>> {
        self.core.revoked_members(membered).await
    }

    /// See [`KeyhiveCore::pending_event_hashes`].
    pub async fn pending_event_hashes(&self) -> HashSet<Digest<StaticEvent<T>>> {
        self.core.pending_event_hashes().await
    }

    /// See [`KeyhiveCore::events_for_agent`].
    pub async fn events_for_agent(
        &self,
        who: impl Into<Identifier>,
    ) -> Result<HashMap<Digest<Event<T>>, Event<T>>, KeylineStorageError<K::Error>> {
        self.core.events_for_agent(who).await
    }

    /// The certificates `who` should hold: the closure of every subject it stands over, and for each subject it was cut off from, only the certificates that explain that, so it learns of its removal and of nothing that happens after.
    ///
    /// See [`KeyhiveCore::certificates_for_agent`].
    pub async fn certificates_for_agent(
        &self,
        who: Identifier,
    ) -> Result<Vec<Certificate<ContentHeads<T>>>, KeylineStorageError<K::Error>> {
        self.core.certificates_for_agent(who).await
    }

    /// See [`KeyhiveCore::static_events_for_agent`].
    pub async fn static_events_for_agent(
        &self,
        who: impl Into<Identifier>,
    ) -> Result<HashMap<Digest<StaticEvent<T>>, StaticEvent<T>>, KeylineStorageError<K::Error>>
    {
        self.core.static_events_for_agent(who).await
    }

    /// Every event `agent` is sent, under the digests they are sent by.
    ///
    /// See [`KeyhiveCore::event_digests_for_agent`].
    pub async fn event_digests_for_agent(
        &self,
        agent: impl Into<Identifier>,
    ) -> Result<HashSet<EventDigest<T>>, KeylineStorageError<K::Error>> {
        self.core.event_digests_for_agent(agent).await
    }

    /// Every event each principal is sent, gathered once and deduplicated.
    ///
    /// See [`KeyhiveCore::all_agent_events`].
    pub async fn all_agent_events(
        &self,
    ) -> Result<AllAgentEvents<T>, KeylineStorageError<K::Error>> {
        self.core.all_agent_events().await
    }

    /// Any identifier, as this replica knows it: a transient handle, built on demand.
    ///
    /// See [`KeyhiveCore::get_principal`].
    pub fn get_principal(&self, id: Identifier) -> Principal<KeyhiveCore<F, S, T, P, C, L, R, K>> {
        self.core.get_principal(id)
    }

    /// An individual this replica holds prekeys for.
    ///
    /// See [`KeyhiveCore::get_individual`].
    pub async fn get_individual(
        &self,
        id: IndividualId,
    ) -> Option<Individual<KeyhiveCore<F, S, T, P, C, L, R, K>>> {
        self.core.get_individual(id).await
    }

    /// A group: a Keyline subject this replica knows as neither an individual nor a document.
    ///
    /// See [`KeyhiveCore::get_group`].
    pub async fn get_group(
        &self,
        id: GroupId,
    ) -> Result<Option<Group<KeyhiveCore<F, S, T, P, C, L, R, K>>>, KeylineStorageError<K::Error>>
    {
        self.core.get_group(id).await
    }

    /// A document this replica holds: it is a member whose creation or invitation has merged.
    ///
    /// See [`KeyhiveCore::get_document`].
    pub async fn get_document(
        &self,
        id: DocumentId,
    ) -> Option<Document<KeyhiveCore<F, S, T, P, C, L, R, K>>> {
        self.core.get_document(id).await
    }

    /// Whether this replica holds the document: it is a member, and its creation or invitation has merged into its CGKA graph.
    ///
    /// See [`KeyhiveCore::has_document`].
    pub async fn has_document(&self, id: DocumentId) -> bool {
        self.core.has_document(id).await
    }

    /// Whether a group with this id is known: a Keyline subject that is neither an individual nor a document here.
    ///
    /// See [`KeyhiveCore::has_group`].
    pub async fn has_group(&self, id: GroupId) -> Result<bool, KeylineStorageError<K::Error>> {
        self.core.has_group(id).await
    }

    /// Whether an individual with this id is known.
    ///
    /// See [`KeyhiveCore::has_individual`].
    pub async fn has_individual(&self, id: IndividualId) -> bool {
        self.core.has_individual(id).await
    }

    /// See [`KeyhiveCore::receive_static_event`].
    pub async fn receive_static_event(
        &self,
        static_event: StaticEvent<T>,
    ) -> Result<(), ReceiveStaticEventError<K::Error>> {
        self.core.receive_static_event(static_event).await
    }

    /// Verify a Keyline certificate and insert it.
    ///
    /// See [`KeyhiveCore::receive_certificate`].
    pub async fn receive_certificate(
        &self,
        cert: Certificate<ContentHeads<T>>,
    ) -> Result<(), ReceiveCertificateError<K::Error>> {
        self.core.receive_certificate(cert).await
    }

    /// See [`KeyhiveCore::receive_cgka_op`].
    pub async fn receive_cgka_op(
        &self,
        signed_op: verified::Signed<CgkaOperation>,
    ) -> Result<(), ReceiveCgkaOpError<K::Error>> {
        self.core.receive_cgka_op(signed_op).await
    }

    /// Export prekey secrets as an opaque blob for backup/migration.
    ///
    /// See [`KeyhiveCore::export_prekey_secrets`].
    pub async fn export_prekey_secrets(&self) -> Zeroizing<Vec<u8>> {
        self.core.export_prekey_secrets().await
    }

    /// Import prekey secrets from a previously exported blob, extending the existing set.
    ///
    /// See [`KeyhiveCore::import_prekey_secrets`].
    pub async fn import_prekey_secrets(
        &self,
        bytes: &[u8],
    ) -> Result<Vec<Arc<StaticEvent<T>>>, ImportPrekeySecretsError> {
        self.core.import_prekey_secrets(bytes).await
    }

    /// Everything this replica cannot recompute, for persistence.
    ///
    /// See [`KeyhiveCore::into_archive`].
    pub async fn into_archive(&self) -> Result<Archive<T>, KeylineStorageError<K::Error>> {
        self.core.into_archive().await
    }

    /// Rebuild a replica from its archive.
    ///
    /// See [`KeyhiveCore::try_from_archive`].
    pub async fn try_from_archive(
        archive: &Archive<T>,
        signer: S,
        ciphertext_store: C,
        listener: L,
        keyline: K,
        csprng: Arc<Mutex<R>>,
    ) -> Result<Self, TryFromArchiveError<K::Error>> {
        KeyhiveCore::try_from_archive(archive, signer, ciphertext_store, listener, keyline, csprng)
            .await
            .map(|core| Self { core })
    }

    /// See [`KeyhiveCore::ingest_archive`].
    pub async fn ingest_archive(
        &self,
        archive: Archive<T>,
    ) -> Result<Vec<Arc<StaticEvent<T>>>, ReceiveStaticEventError<K::Error>> {
        self.core.ingest_archive(archive).await
    }

    /// See [`KeyhiveCore::ingest_unsorted_static_events`].
    pub async fn ingest_unsorted_static_events(
        &self,
        events: Vec<StaticEvent<T>>,
    ) -> Vec<Arc<StaticEvent<T>>> {
        self.core.ingest_unsorted_static_events(events).await
    }

    /// See [`KeyhiveCore::stats`].
    pub async fn stats(&self) -> Stats {
        self.core.stats().await
    }
}

impl<
        F: FutureForm,
        S: AsyncSigner<F> + Clone,
        T: ContentRef,
        P: Decode,
        C: CiphertextStore<F, T, P> + CiphertextStoreExt<F, T, P> + Clone,
        L: MembershipListener<F, T>,
        R: rand::CryptoRng,
        K: Keyline<F, RetentionWatermark = ContentHeads<T>>,
    > Clone for Keyhive<F, S, T, P, C, L, R, K>
{
    fn clone(&self) -> Self {
        Self {
            core: self.core.dupe(),
        }
    }
}

impl<
        F: FutureForm,
        S: AsyncSigner<F> + Clone,
        T: ContentRef,
        P: Decode,
        C: CiphertextStore<F, T, P> + CiphertextStoreExt<F, T, P> + Clone,
        L: MembershipListener<F, T>,
        R: rand::CryptoRng,
        K: Keyline<F, RetentionWatermark = ContentHeads<T>>,
    > Dupe for Keyhive<F, S, T, P, C, L, R, K>
{
}

impl<
        F: FutureForm,
        S: AsyncSigner<F> + Clone,
        T: ContentRef,
        P: Decode,
        C: CiphertextStore<F, T, P> + CiphertextStoreExt<F, T, P> + Clone,
        L: MembershipListener<F, T>,
        R: rand::CryptoRng,
        K: Keyline<F, RetentionWatermark = ContentHeads<T>>,
    > fmt::Debug for Keyhive<F, S, T, P, C, L, R, K>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keyhive").field("core", &self.core).finish()
    }
}

/// A [`Keyhive`] that keeps everything in memory: an in-memory signer,
/// ciphertext store and Keyline store, no listener, and the system RNG.
/// Content refs are `T`, 32 bytes by default.
pub type MemoryKeyhive<T = [u8; 32]> = Keyhive<
    Sendable,
    MemorySigner,
    T,
    Vec<u8>,
    MemoryCiphertextStore<T, Vec<u8>>,
    NoListener,
    UnwrapErr<SysRng>,
    MemoryKeyline<ContentHeads<T>>,
>;
