//! Thin wrapper around [`beekem::cgka::Cgka`] that converts between
//! keyhive_core domain IDs ([`IndividualId`] / [`DocumentId`]) and
//! beekem IDs ([`beekem::id::MemberId`] /
//! [`beekem::id::TreeId`]) at the API boundary.

pub(crate) mod certificate_sets;
pub(crate) mod citations;

use crate::principal::{document::id::DocumentId, individual::id::IndividualId};
use beekem::{
    cgka::ImplicitRemovesProtocol,
    collections::Set,
    error::CgkaError,
    id::{MemberId, TreeId},
    keys::{LeafKeyPair, ShareKeyMap},
    operation::{CgkaBatch, CgkaChange, CgkaOperation, CitationId},
    pcs_key::PcsKey,
};
use dupe::Dupe;
use future_form::FutureForm;
use keyhive_content::{
    application_secret::{ApplicationSecret, GroupSecret},
    encrypted::{EncryptedContent, PredecessorRefs},
    reference::ContentRef,
};
use keyhive_crypto::{
    digest::Digest,
    share_key::{ShareKey, ShareSecretKey},
    signer::async_signer::AsyncSigner,
    symmetric_key::SymmetricKey,
    verified::Verified,
    verifying_key::VerifyingKey,
};
use nonempty::NonEmpty;
use rand::CryptoRng;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::Arc,
};
use tracing::instrument;

/// Exposes CGKA (Continuous Group Key Agreement) operations like deriving
/// a new application secret, rotating keys, and adding and removing members
/// from the group.
///
/// A CGKA protocol is responsible for maintaining a stream of shared group keys
/// updated over time. We are using a variant of the TreeKEM protocol (which
/// we call BeeKEM) adapted for local-first contexts.
///
/// We assume that all operations are received in causal order (a property
/// guaranteed by Keyhive as a whole).
///
/// This is a thin wrapper around [`beekem::cgka::Cgka`] that converts between
/// keyhive_core domain IDs and beekem IDs at the API boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgka<M>(beekem::cgka::Cgka<M>);

impl<M: ImplicitRemovesProtocol> Cgka<M> {
    pub fn new(
        doc_id: DocumentId,
        owner_id: IndividualId,
        owner_sks: ShareKeyMap,
        implicit_removes_protocol: M,
    ) -> Self {
        Cgka(beekem::cgka::Cgka::new(
            TreeId::from(doc_id),
            MemberId::from(owner_id),
            owner_sks,
            implicit_removes_protocol,
        ))
    }

    pub fn with_new_owner(
        &self,
        my_id: IndividualId,
        owner_sks: ShareKeyMap,
    ) -> Result<Self, CgkaError> {
        Ok(Cgka(
            self.0.with_new_owner(MemberId::from(my_id), owner_sks)?,
        ))
    }

    pub fn ops_count(&self) -> usize {
        self.0.ops_count()
    }

    pub fn try_pcs_key_hash(&mut self) -> Result<Digest<PcsKey>, CgkaError> {
        let pcs_key = self.0.decrypt_current_group_secret()?;
        Ok(pcs_key.digest())
    }

    pub fn owner_sks(&self) -> &ShareKeyMap {
        &self.0.owner_sks
    }

    pub fn owner_sks_mut(&mut self) -> &mut ShareKeyMap {
        &mut self.0.owner_sks
    }

    /// The application secret for new content at `content_ref` with
    /// predecessors `pred_refs`, derived from the current CGKA group
    /// secret. If BeeKEM's `Cgka::group_secret_for_write` rotated
    /// this member's leaf first, that rotation is returned with it.
    pub async fn new_app_secret_for<
        F: FutureForm,
        S: AsyncSigner<F>,
        T: ContentRef,
        R: CryptoRng,
    >(
        &mut self,
        content_ref: &T,
        pred_refs: &[T],
        signer: &S,
        csprng: &mut R,
    ) -> Result<
        (
            ApplicationSecret<T>,
            Option<(Verified<CgkaOperation>, LeafKeyPair)>,
        ),
        CgkaError,
    > {
        let (pcs_key, op_hash, rotation) = self.0.group_secret_for_write(signer, csprng).await?;
        let app_secret = GroupSecret(pcs_key.0.clone()).derive_application_secret(
            content_ref,
            &PredecessorRefs::digest(pred_refs),
            &op_hash.coerce(),
        );
        Ok((app_secret, rotation))
    }

    /// The application key `encrypted` was encrypted under, derived from the
    /// group secret its header refers to. Fails as BeeKEM's
    /// `Cgka::group_secret_from_hashes` does if that secret cannot be found or
    /// does not match its hash.
    #[instrument(skip_all)]
    pub fn decryption_key_for<T, Cr: ContentRef>(
        &mut self,
        encrypted: &EncryptedContent<T, Cr>,
    ) -> Result<SymmetricKey, CgkaError> {
        let pcs_key = self.0.group_secret_from_hashes(
            &encrypted.group_secret_hash.coerce(),
            &encrypted.group_secret_origin_hash.coerce(),
        )?;
        let app_secret = GroupSecret(pcs_key.0.clone()).derive_application_secret(
            &encrypted.content_ref,
            &encrypted.pred_refs,
            &encrypted.group_secret_origin_hash,
        );
        Ok(app_secret.key())
    }

    /// Add a member, returning its add operation or `None` if the member
    /// is already in the CGKA group. `key_proof` is the encoded prekey operation in
    /// which the member published `pk`.
    pub async fn add<F: FutureForm, S: AsyncSigner<F>, R: rand::CryptoRng>(
        &mut self,
        id: IndividualId,
        pk: ShareKey,
        key_proof: Option<Vec<u8>>,
        citations: BTreeSet<CitationId>,
        signer: &S,
        csprng: &mut R,
    ) -> Result<Option<Verified<CgkaOperation>>, CgkaError> {
        self.0
            .add(MemberId::from(id), pk, key_proof, citations, signer, csprng)
            .await
    }

    #[allow(clippy::type_complexity)]
    pub async fn add_multiple<F: FutureForm, S: AsyncSigner<F>, R: rand::CryptoRng>(
        &mut self,
        members: NonEmpty<(
            IndividualId,
            ShareKey,
            Option<Vec<u8>>,
            BTreeSet<CitationId>,
        )>,
        signer: &S,
        csprng: &mut R,
    ) -> Result<Vec<Verified<CgkaOperation>>, CgkaError> {
        let converted =
            members.map(|(id, pk, proof, cited)| (MemberId::from(id), pk, proof, cited));
        self.0.add_multiple(converted, signer, csprng).await
    }

    /// Create a [`CgkaChange::Remove`] without explicitly listing
    /// targets. Specific members to be removed are determined by
    /// `citations`.
    pub async fn remove_by_citations<F: FutureForm, S: AsyncSigner<F>>(
        &mut self,
        citations: BTreeSet<CitationId>,
        signer: &S,
    ) -> Result<Verified<CgkaOperation>, CgkaError> {
        self.0.remove_by_citations(citations, signer).await
    }

    /// This `Cgka`, removing members according to `protocol` from now on.
    /// Operations already recorded are replayed under it before the CGKA's
    /// next use.
    pub(crate) fn with_implicit_removes_protocol<P: ImplicitRemovesProtocol>(
        self,
        protocol: P,
    ) -> Cgka<P> {
        Cgka(self.0.with_implicit_removes_protocol(protocol))
    }

    /// The operations the next operation created here will have as its
    /// predecessors.
    pub fn heads(&self) -> &Set<Digest<CgkaOperation>> {
        self.0.heads()
    }

    /// The operation in the CGKA graph with this digest.
    pub(crate) fn op(
        &self,
        digest: &Digest<CgkaOperation>,
    ) -> Option<&Arc<Verified<CgkaOperation>>> {
        self.0.op(digest)
    }

    pub async fn update<F: FutureForm, S: AsyncSigner<F>, R: CryptoRng>(
        &mut self,
        new_pk: ShareKey,
        new_sk: ShareSecretKey,
        signer: &S,
        csprng: &mut R,
    ) -> Result<(PcsKey, Verified<CgkaOperation>, LeafKeyPair), CgkaError> {
        self.0.update(new_pk, new_sk, signer, csprng).await
    }

    pub fn owner_leaf_key(&self) -> Option<ShareKey> {
        self.0.owner_leaf_key()
    }

    pub fn group_size(&self) -> u32 {
        self.0.group_size()
    }

    /// Rebuild the materialized CGKA group from its operations if some were recorded
    /// but not applied. Fails with `CgkaError::MembershipUnknown`, changing
    /// nothing, if its implicit removes protocol lacks an answer the rebuild
    /// needs.
    pub(crate) fn replay_if_pending(&mut self) -> Result<(), CgkaError> {
        self.0.replay_if_pending()
    }

    /// Every certificate set a replay of the whole history asks the
    /// implicit removes protocol about.
    pub(crate) fn membership_sets(&self) -> Result<Vec<BTreeSet<CitationId>>, CgkaError> {
        self.0.membership_sets()
    }

    /// The individuals currently in this document's CGKA group.
    pub fn member_ids(&mut self) -> Result<impl Iterator<Item = IndividualId> + '_, CgkaError> {
        Ok(self.0.member_ids()?.map(IndividualId::from))
    }

    pub fn merge_concurrent_operation(
        &mut self,
        op: Arc<Verified<CgkaOperation>>,
    ) -> Result<bool, CgkaError> {
        self.0.merge_concurrent_operation(op)
    }

    pub fn ops(&self) -> Result<NonEmpty<CgkaBatch>, CgkaError> {
        self.0.ops()
    }

    /// Whether every one of `op_hashes` is in the CGKA graph.
    pub fn contains_all<'a>(
        &self,
        op_hashes: impl IntoIterator<Item = &'a Digest<CgkaOperation>>,
    ) -> bool {
        self.0.contains_all(op_hashes)
    }

    /// Merge an add whose key's secret `sk` this replica has (an invitation
    /// to it), making the added member the owner. Returns `false`, changing
    /// nothing, if the CGKA graph already has it.
    pub fn merge_invite(
        &mut self,
        op: Arc<Verified<CgkaOperation>>,
        sk: &ShareSecretKey,
    ) -> Result<bool, CgkaError> {
        let CgkaChange::Add { added_id, pk, .. } = &op.payload().change else {
            return Err(CgkaError::UnexpectedInviteOperation);
        };
        let (added_id, pk) = (added_id.clone(), pk.dupe());
        // Don't merge an op we already have.
        if self.op(&op.digest()).is_some() {
            return Ok(false);
        }
        if !self.contains_all(op.payload().predecessors()) {
            return Err(CgkaError::OutOfOrderOperation);
        }
        // Check if we should replay first, so that a replay lacking a membership answer
        // fails before the owner changes.
        self.replay_if_pending()?;
        let mut owner_sks = self.owner_sks().clone();
        owner_sks.insert(pk, sk.clone());
        *self = self.with_new_owner(added_id.into(), owner_sks)?;
        self.merge_concurrent_operation(op)
    }
}

/// CGKA ops for all principals, with shared storage.
///
/// CGKA ops are stored per document. Each principal has an index pointing to the
/// documents it has standing over in Keyline.
#[derive(Debug)]
pub struct AllCgkaOps {
    /// CGKA ops per doc, keyed by doc VerifyingKey.
    pub ops: HashMap<VerifyingKey, Vec<Arc<Verified<CgkaOperation>>>>,

    /// For each principal: the set of doc identifiers whose ops are reachable.
    pub index: HashMap<VerifyingKey, HashSet<VerifyingKey>>,
}

impl AllCgkaOps {
    /// Returns the set of principal identifiers that have reachable CGKA ops.
    pub fn agents(&self) -> impl Iterator<Item = &VerifyingKey> {
        self.index.keys()
    }

    /// Returns an iterator over all reachable CGKA ops for the given principal
    /// (flattened across all documents), or `None` if the principal is not in the index.
    pub fn ops_for_agent(
        &self,
        agent_id: &VerifyingKey,
    ) -> Option<impl Iterator<Item = &Arc<Verified<CgkaOperation>>>> {
        self.index.get(agent_id).map(|doc_ids| {
            doc_ids
                .iter()
                .filter_map(|doc_id| self.ops.get(doc_id))
                .flat_map(|ops| ops.iter())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use beekem::{cgka::NoImplicitRemoves, predecessors::Predecessors};
    use keyhive_crypto::signer::memory::MemorySigner;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};

    #[test]
    fn an_invitation_whose_predecessor_is_missing_changes_nothing() -> testresult::TestResult {
        let mut csprng = UnwrapErr(SysRng);
        let signer = MemorySigner::generate(&mut csprng);
        let doc_id = DocumentId::generate(&mut csprng);
        let owner = IndividualId::from(MemberId::from(
            &keyhive_crypto::signer::generate_signing_key(&mut csprng),
        ));
        let mut cgka = Cgka::new(doc_id.dupe(), owner, ShareKeyMap::new(), NoImplicitRemoves);
        let invitee_sk = ShareSecretKey::generate(&mut csprng);
        let invite = Verified::sign_sync(
            &CgkaOperation {
                doc_id: TreeId::from(doc_id),
                predecessors: Predecessors::from([Digest::from([9u8; 32])]),
                change: CgkaChange::Add {
                    added_id: MemberId::from(&keyhive_crypto::signer::generate_signing_key(
                        &mut csprng,
                    )),
                    pk: invitee_sk.share_key(),
                    invitation: None,
                    key_proof: None,
                    citations: BTreeSet::new(),
                },
            },
            &signer,
        )?;
        let before = cgka.clone();

        let result = cgka.merge_invite(Arc::new(invite), &invitee_sk);

        assert!(
            matches!(result, Err(CgkaError::OutOfOrderOperation)),
            "{result:?}"
        );
        assert_eq!(
            cgka, before,
            "the owner changed for an invitation that did not merge"
        );
        Ok(())
    }
}
