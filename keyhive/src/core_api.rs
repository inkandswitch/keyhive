//! The core's API on the façade: each method calls
//! [`keyhive_core::keyhive::Keyhive`]'s method of the same name.

use crate::Keyhive;
use beekem::{keys::LeafKeyPair, operation::CgkaOperation, pcs_key::PcsKey};
use future_form::FutureForm;
use keyhive_codec::traits::{Decode, Encode};
use keyhive_content::{
    encrypted::EncryptedContent,
    envelope::Envelope,
    reference::ContentRef,
    store::{CausalDecryptionError, CausalDecryptionState, CiphertextStore, CiphertextStoreExt},
};
use keyhive_core::{
    all_agent_events::{AllAgentEvents, EventDigest},
    archive::Archive,
    certificate::KeylineStorageError,
    cgka::AllCgkaOps,
    contact_card::ContactCard,
    content::heads::ContentHeads,
    error::not_found::NotFound,
    event::{static_event::StaticEvent, Event},
    keyhive::{
        CausalDecryptError, CgkaSyncError, EncryptContentError, GenerateGroupError,
        ReceiveCertificateError, ReceiveCgkaOpError, ReceiveStaticEventError,
    },
    listener::membership::MembershipListener,
    principal::{
        active::ImportPrekeySecretsError,
        document::{
            id::DocumentId, AddMemberError, DecryptError, Document, EncryptError,
            EncryptedContentWithUpdate, GenerateDocError,
        },
        group::{id::GroupId, Group, RevokeMemberError},
        individual::{
            id::IndividualId,
            op::{
                add_key::AddKeyOp, rotate_key::RotateKeyOp, AllReachablePrekeyOps, KeyOp, KeyOps,
            },
            Individual, IndividualState, ReceivePrekeyOpError,
        },
        membered::id::MemberedId,
        Principal,
    },
    stats::Stats,
    update::{AddMemberUpdate, AddMembersUpdate, RevokeMemberUpdate},
};
use keyhive_crypto::{
    bytes::Bytes,
    digest::Digest,
    identifier::Identifier,
    share_key::ShareKey,
    signer::async_signer::AsyncSigner,
    symmetric_key::SymmetricKey,
    verified::{self, SignError, Verified},
};
use keyline::{certificate::Certificate, contract::Keyline, delegation::Delegation, power::Power};
use nonempty::NonEmpty;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};
use zeroize::Zeroizing;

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
    /// This replica's identity.
    pub fn id(&self) -> IndividualId {
        self.core.id()
    }

    /// Generate a document: root edges as for a group, and a CGKA group
    /// containing every reader they admit whose prekey operation this replica
    /// has.
    pub async fn generate_doc(
        &self,
        coparents: Vec<Identifier>,
        initial_content_heads: NonEmpty<T>,
    ) -> Result<DocumentId, GenerateDocError<K::Error>> {
        self.core
            .generate_doc(coparents, initial_content_heads)
            .await
    }

    /// Encrypt `content` into `doc` after `pred_refs`, with the key this document has for
    /// each, from content it has written or read. A reader who opens the result can then
    /// open each predecessor and traverse back from there with
    /// [`Keyhive::try_causal_decrypt_content`] or [`Keyhive::try_causal_decrypt_from_keys`].
    /// If a content ref appears more than once in `pred_refs`, it is one predecessor.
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

    /// What access `who` has for `doc`. Returns `None` for no access.
    pub async fn access_for_doc(
        &self,
        who: impl Into<Identifier>,
        doc: DocumentId,
    ) -> Result<Option<Power>, KeylineStorageError<K::Error>> {
        self.core.access_for_doc(who, doc).await
    }

    /// Delegate `to_add` `can` access to `resource`.
    pub async fn add_member(
        &self,
        to_add: impl Into<Identifier>,
        resource: impl Into<MemberedId>,
        can: Power,
    ) -> Result<AddMemberUpdate, AddMemberError<K::Error>> {
        self.core.add_member(to_add, resource, can).await
    }

    /// Everyone who reaches `membered`, including through nested groups.
    pub async fn reachable_members(
        &self,
        membered: impl Into<MemberedId>,
    ) -> Result<BTreeMap<Identifier, Power>, KeylineStorageError<K::Error>> {
        self.core.reachable_members(membered).await
    }

    /// Ingest events in any order, as received from a sync. Returns the
    /// events that are still waiting on others.
    pub async fn ingest_unsorted_static_events(
        &self,
        events: Vec<StaticEvent<T>>,
    ) -> Vec<Arc<StaticEvent<T>>> {
        self.core.ingest_unsorted_static_events(events).await
    }

    /// Receive one event whose dependencies have already arrived. Use
    /// [`Keyhive::ingest_unsorted_static_events`] for events in any order.
    pub async fn receive_static_event(
        &self,
        static_event: StaticEvent<T>,
    ) -> Result<(), ReceiveStaticEventError<K::Error>> {
        self.core.receive_static_event(static_event).await
    }

    /// Verify a Keyline certificate and insert it. Never pending: a
    /// certificate needs nothing else to arrive first.
    pub async fn receive_certificate(
        &self,
        cert: Certificate<ContentHeads<T>>,
    ) -> Result<(), ReceiveCertificateError<K::Error>> {
        self.core.receive_certificate(cert).await
    }

    /// Verify a CGKA operation and apply it to its document's CGKA graph.
    pub async fn receive_cgka_op(
        &self,
        signed_op: verified::Signed<CgkaOperation>,
    ) -> Result<(), ReceiveCgkaOpError<K::Error>> {
        self.core.receive_cgka_op(signed_op).await
    }

    /// Receive a prekey operation, whose signature was checked against its
    /// issuer.
    pub async fn receive_prekey_op(&self, key_op: &KeyOp) -> Result<(), ReceivePrekeyOpError> {
        self.core.receive_prekey_op(key_op).await
    }

    /// Every CGKA operation in this replica's CGKA graph for `doc`, joined or
    /// not. Returns `None` if it holds none.
    pub async fn cgka_ops_for_doc(
        &self,
        doc: &DocumentId,
    ) -> Option<Vec<Arc<Verified<CgkaOperation>>>> {
        self.core.cgka_ops_for_doc(doc).await
    }

    /// The CGKA operations of every document whose CGKA graph this replica
    /// holds and that `who` stands over, relays included.
    pub async fn cgka_ops_reachable_by_agent(
        &self,
        who: impl Into<Identifier>,
    ) -> Result<Vec<Arc<Verified<CgkaOperation>>>, KeylineStorageError<K::Error>> {
        self.core.cgka_ops_reachable_by_agent(who).await
    }

    /// [`Keyhive::cgka_ops_reachable_by_agent`] for every principal, in one
    /// pass.
    pub async fn cgka_ops_for_all_agents(
        &self,
    ) -> Result<AllCgkaOps, KeylineStorageError<K::Error>> {
        self.core.cgka_ops_for_all_agents().await
    }

    /// Every prekey operation `who` is sent, grouped by the identifier they
    /// belong to: its own, and those of every agent referenced by the
    /// certificates and CGKA operations it is sent.
    pub async fn reachable_prekey_ops_for_agent(
        &self,
        who: impl Into<Identifier>,
    ) -> Result<KeyOps, KeylineStorageError<K::Error>> {
        self.core.reachable_prekey_ops_for_agent(who).await
    }

    /// [`Keyhive::reachable_prekey_ops_for_agent`] for every principal, in one
    /// pass.
    pub async fn reachable_prekey_ops_for_all_agents(
        &self,
    ) -> Result<AllReachablePrekeyOps, KeylineStorageError<K::Error>> {
        self.core.reachable_prekey_ops_for_all_agents().await
    }

    /// Every event `who` is sent, by digest, as a sync session sends them.
    pub async fn static_events_for_agent(
        &self,
        who: impl Into<Identifier>,
    ) -> Result<HashMap<Digest<StaticEvent<T>>, StaticEvent<T>>, KeylineStorageError<K::Error>>
    {
        self.core.static_events_for_agent(who).await
    }

    /// This replica's current contact card, for others to add it with.
    pub async fn get_existing_contact_card(&self) -> ContactCard {
        self.core.get_existing_contact_card().await
    }

    /// Generate a group: the active individual and `coparents` are its admins, by
    /// root edges signed with a fresh key that is then discarded.
    pub async fn generate_group(
        &self,
        coparents: Vec<Identifier>,
    ) -> Result<GroupId, GenerateGroupError<K::Error>> {
        self.core.generate_group(coparents).await
    }

    /// Revoke `to_revoke`'s membership in `resource`.
    #[allow(clippy::type_complexity)]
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

    /// Receive `contact_card`, and report who it belongs to.
    pub async fn receive_contact_card(
        &self,
        contact_card: &ContactCard,
    ) -> Result<IndividualId, ReceivePrekeyOpError> {
        self.core.receive_contact_card(contact_card).await
    }

    /// Whether this replica holds the document: it is a member, and its
    /// creation or invitation has merged into its CGKA graph. To a replica that does
    /// not, such as a relay, a document is a Keyline subject like a group.
    pub async fn has_document(&self, id: DocumentId) -> bool {
        self.core.has_document(id).await
    }

    /// Everyone a delegation about `membered` once admitted, whose delegation
    /// was revoked, and who is no longer a member by any route; each at the
    /// best power a revoked delegation had named.
    pub async fn revoked_members(
        &self,
        membered: impl Into<MemberedId>,
    ) -> Result<BTreeMap<Identifier, Power>, KeylineStorageError<K::Error>> {
        self.core.revoked_members(membered).await
    }

    /// Whether an individual with this id is known.
    pub async fn has_individual(&self, id: IndividualId) -> bool {
        self.core.has_individual(id).await
    }

    /// An individual this replica holds prekeys for.
    pub async fn get_individual(
        &self,
        id: IndividualId,
    ) -> Option<Individual<keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>>> {
        self.core.get_individual(id).await
    }

    /// Add a prekey to this identity.
    pub async fn expand_prekeys(&self) -> Result<Verified<AddKeyOp>, SignError> {
        self.core.expand_prekeys().await
    }

    /// The live delegations whose subject is `subject`: its direct members,
    /// each with the certificate that admits it. Empty for a subject we have
    /// not heard of.
    pub async fn delegations_about(
        &self,
        subject: impl Into<Identifier>,
    ) -> Result<Vec<Arc<verified::Signed<Delegation>>>, KeylineStorageError<K::Error>> {
        self.core.delegations_about(subject).await
    }

    /// The hash of `doc`'s current PCS key. Returns `None` if it has no key to hash.
    pub async fn try_pcs_key_hash(&self, doc: DocumentId) -> Option<Digest<PcsKey>> {
        self.core.try_pcs_key_hash(doc).await
    }

    /// [`Keyhive::try_encrypt_content`], also returning the application secret the content
    /// was encrypted under.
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

    /// Traverse back over `store` from `start`, each entry a block's content ref
    /// and the key that opens it, as
    /// [`CiphertextStoreExt::try_causal_decrypt_from_keys`] does. If this replica
    /// is a member of `doc`, it remembers the key of each block read so a later
    /// write can refer to that block as a predecessor.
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
            .try_causal_decrypt_from_keys(doc, start, store)
            .await
    }

    /// Counts of what this replica holds.
    pub async fn stats(&self) -> Stats {
        self.core.stats().await
    }

    /// Sign opaque bytes on behalf of an application, under [`Kind::BYTES`](keyhive_crypto::signable::Kind::BYTES).
    pub async fn sign_bytes(&self, bytes: Vec<u8>) -> Result<Verified<Bytes>, SignError> {
        self.core.sign_bytes(bytes).await
    }

    /// Record `heads` as `doc`'s current content heads: the watermark this
    /// replica's revocations record for the document. Keyhive does not follow
    /// content itself, so the application sets the heads it has seen. An empty
    /// set means none are known, and revocations leave the document out.
    pub async fn set_content_heads<I: IntoIterator<Item = T>>(
        &self,
        doc: DocumentId,
        heads: I,
    ) -> Result<(), NotFound> {
        self.core.set_content_heads(doc, heads).await
    }

    /// Replace `prekey` with a new one.
    pub async fn rotate_prekey(
        &self,
        prekey: ShareKey,
    ) -> Result<Verified<RotateKeyOp>, SignError> {
        self.core.rotate_prekey(prekey).await
    }

    /// Add an individual to the table. `false`, and nothing changes, if it is
    /// already there.
    pub async fn register_individual(&self, individual: IndividualState) -> bool {
        self.core.register_individual(individual).await
    }

    /// The digests of events waiting on others before they can be applied.
    pub async fn pending_event_hashes(&self) -> HashSet<Digest<StaticEvent<T>>> {
        self.core.pending_event_hashes().await
    }

    /// Import prekey secrets from a previously exported blob, extending the existing set.
    pub async fn import_prekey_secrets(
        &self,
        bytes: &[u8],
    ) -> Result<Vec<Arc<StaticEvent<T>>>, ImportPrekeySecretsError> {
        self.core.import_prekey_secrets(bytes).await
    }

    /// Whether `doc` has a key for `content_ref`. Returns `false` if this replica
    /// has not joined `doc`.
    pub async fn has_key_for(&self, doc: DocumentId, content_ref: &T) -> bool {
        self.core.has_key_for(doc, content_ref).await
    }

    /// Whether a group with this id is known: a Keyline subject that is
    /// neither an individual nor a document here.
    pub async fn has_group(&self, id: GroupId) -> Result<bool, KeylineStorageError<K::Error>> {
        self.core.has_group(id).await
    }

    /// Whether this replica knows `id`: an individual (including itself), a
    /// document it holds, or another Keyline subject, such as a group or a
    /// document it only relays.
    pub async fn has_agent(&self, id: Identifier) -> Result<bool, KeylineStorageError<K::Error>> {
        self.core.has_agent(id).await
    }

    /// Any identifier, as this replica knows it: a transient handle, built on
    /// demand.
    pub fn get_principal(
        &self,
        id: Identifier,
    ) -> Principal<keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>> {
        self.core.get_principal(id)
    }

    /// A group: a Keyline subject this replica knows as neither an individual
    /// nor a document.
    pub async fn get_group(
        &self,
        id: GroupId,
    ) -> Result<
        Option<Group<keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>>>,
        KeylineStorageError<K::Error>,
    > {
        self.core.get_group(id).await
    }

    /// A document this replica holds: it is a member whose creation or
    /// invitation has merged.
    pub async fn get_document(
        &self,
        id: DocumentId,
    ) -> Option<Document<keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>>> {
        self.core.get_document(id).await
    }

    /// Generate a new contact card, rotating a prekey in the process.
    pub async fn generate_contact_card(&self) -> Result<ContactCard, SignError> {
        self.core.generate_contact_card().await
    }

    /// Rotate this identity's key in `doc`'s CGKA group, after first issuing
    /// the CGKA operations this replica's certificates imply for the document.
    pub async fn force_pcs_update(
        &self,
        doc: DocumentId,
    ) -> Result<(Verified<CgkaOperation>, LeafKeyPair), EncryptError> {
        self.core.force_pcs_update(doc).await
    }

    /// Export prekey secrets as an opaque blob for backup/migration.
    pub async fn export_prekey_secrets(&self) -> Zeroizing<Vec<u8>> {
        self.core.export_prekey_secrets().await
    }

    /// Every event `who` is sent, by digest.
    #[allow(clippy::type_complexity)]
    pub async fn events_for_agent(
        &self,
        who: impl Into<Identifier>,
    ) -> Result<HashMap<Digest<Event<T>>, Event<T>>, KeylineStorageError<K::Error>> {
        self.core.events_for_agent(who).await
    }

    /// Every event `agent` is sent, under the digests they are sent by.
    pub async fn event_digests_for_agent(
        &self,
        agent: impl Into<Identifier>,
    ) -> Result<HashSet<EventDigest<T>>, KeylineStorageError<K::Error>> {
        self.core.event_digests_for_agent(agent).await
    }

    /// The certificates `who` should hold: the closure of every subject it
    /// stands over, and for each subject it was cut off from, only the
    /// certificates that explain that, so it learns of its removal and of
    /// nothing that happens after.
    pub async fn certificates_for_agent(
        &self,
        who: Identifier,
    ) -> Result<Vec<Certificate<ContentHeads<T>>>, KeylineStorageError<K::Error>> {
        self.core.certificates_for_agent(who).await
    }

    /// Every event each principal is sent, gathered once and deduplicated.
    pub async fn all_agent_events(
        &self,
    ) -> Result<AllAgentEvents<T>, KeylineStorageError<K::Error>> {
        self.core.all_agent_events().await
    }

    /// Add this identity to `doc_id`'s CGKA group, for a reader who is not a
    /// member because no writer has its prekeys. Returns whether it did.
    pub async fn add_self_to(&self, doc_id: DocumentId) -> Result<bool, CgkaSyncError<K::Error>> {
        self.core.add_self_to(doc_id).await
    }

    /// Delegate `to_add` `can` access to each of `resources`, inserting the
    /// delegations as one batch. The delegations are returned in the order of
    /// `resources`.
    pub async fn add_member_to_each(
        &self,
        to_add: impl Into<Identifier>,
        resources: &[MemberedId],
        can: Power,
    ) -> Result<AddMembersUpdate, AddMemberError<K::Error>> {
        self.core.add_member_to_each(to_add, resources, can).await
    }

    /// The documents `who` reaches and at what access level.
    pub async fn docs_reachable_by_agent(
        &self,
        who: impl Into<Identifier>,
    ) -> Result<BTreeMap<DocumentId, Power>, KeylineStorageError<K::Error>> {
        self.core.docs_reachable_by_agent(who).await
    }

    /// The groups and documents `who` reaches and at what access level.
    pub async fn membered_reachable_by_agent(
        &self,
        who: impl Into<Identifier>,
    ) -> Result<BTreeMap<MemberedId, Power>, KeylineStorageError<K::Error>> {
        self.core.membered_reachable_by_agent(who).await
    }

    /// Everything this replica cannot recompute, for persistence, except the
    /// secrets of the published keys' readers: keep the keys, and import them
    /// again after restoring.
    ///
    /// The archive holds secret keys: store it with
    /// [`Archive::encode_zeroizing`].
    pub async fn into_archive(&self) -> Result<Archive<T>, KeylineStorageError<K::Error>> {
        self.core.into_archive().await
    }

    /// Merge another archive into this replica.
    #[allow(clippy::type_complexity)]
    pub async fn ingest_archive(
        &self,
        archive: Archive<T>,
    ) -> Result<Vec<Arc<StaticEvent<T>>>, ReceiveStaticEventError<K::Error>> {
        self.core.ingest_archive(archive).await
    }

    /// Decrypt `encrypted` out of `doc`.
    pub async fn try_decrypt_content(
        &self,
        doc: DocumentId,
        encrypted: &EncryptedContent<P, T>,
    ) -> Result<Envelope<T, Vec<u8>>, DecryptError> {
        self.core.try_decrypt_content(doc, encrypted).await
    }

    /// [`Self::try_decrypt_content`], also returning the application secret
    /// the content was encrypted under, as causal decryption starts from.
    pub async fn try_decrypt_content_keyed(
        &self,
        doc: DocumentId,
        encrypted: &EncryptedContent<P, T>,
    ) -> Result<(Envelope<T, Vec<u8>>, SymmetricKey), DecryptError> {
        self.core.try_decrypt_content_keyed(doc, encrypted).await
    }

    /// Decrypt `encrypted` out of `doc`, then walk back through the ancestors
    /// it lists, and theirs in turn.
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

    /// Every document this replica's identity reaches, and its access to each.
    pub async fn reachable_docs(
        &self,
    ) -> Result<BTreeMap<DocumentId, Power>, KeylineStorageError<K::Error>> {
        self.core.reachable_docs().await
    }

    /// [`Self::reachable_docs`], with each document's handle.
    #[allow(clippy::type_complexity)]
    pub async fn reachable_doc_handles(
        &self,
    ) -> Result<
        BTreeMap<
            DocumentId,
            (
                Document<keyhive_core::keyhive::Keyhive<F, S, T, P, C, L, R, K>>,
                Power,
            ),
        >,
        KeylineStorageError<K::Error>,
    > {
        self.core.reachable_doc_handles().await
    }
}
