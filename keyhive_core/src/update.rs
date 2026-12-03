//! What a membership write produced: the Keyline certificates it inserted,
//! the CGKA adds and removes it issued for each local document whose
//! readers those certificates changed.

use crate::content::heads::ContentHeads;
use beekem::operation::CgkaOperation;
use keyhive_content::reference::ContentRef;
use keyhive_crypto::verified::Verified;
use keyline::{delegation::Delegation, revocation::Revocation};
use std::sync::Arc;

/// What [`KeyhiveCore::add_member`](crate::keyhive::KeyhiveCore::add_member) produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddMemberUpdate {
    /// The delegation granting the new member its power.
    pub delegation: Arc<Verified<Delegation>>,

    /// The CGKA operations issued for each local document whose readers
    /// this write changed.
    pub cgka_ops: Vec<Verified<CgkaOperation>>,
}

/// What [`KeyhiveCore::add_member_to_each`](crate::keyhive::KeyhiveCore::add_member_to_each) produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddMembersUpdate {
    /// One delegation for each resource, in the order given.
    pub delegations: Vec<Arc<Verified<Delegation>>>,

    /// The CGKA operations issued for each local document whose readers
    /// this write changed.
    pub cgka_ops: Vec<Verified<CgkaOperation>>,
}

/// What [`KeyhiveCore::revoke_member`](crate::keyhive::KeyhiveCore::revoke_member) produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeMemberUpdate<T: ContentRef> {
    pub(crate) revocations: Vec<Arc<Verified<Revocation<ContentHeads<T>>>>>,
    pub(crate) redelegations: Vec<Arc<Verified<Delegation>>>,
    pub(crate) cgka_ops: Vec<Verified<CgkaOperation>>,
}

impl<T: ContentRef> RevokeMemberUpdate<T> {
    /// A revocation of every delegation from the resource to the member that
    /// the writer could revoke.
    pub fn revocations(&self) -> &[Arc<Verified<Revocation<ContentHeads<T>>>>] {
        &self.revocations
    }

    /// Adoption: delegations from the revoker that keep the members the
    /// revoked member had admitted.
    pub fn redelegations(&self) -> &[Arc<Verified<Delegation>>] {
        &self.redelegations
    }

    /// The CGKA operations issued for each local document whose readers
    /// this write changed.
    pub fn cgka_ops(&self) -> &[Verified<CgkaOperation>] {
        &self.cgka_ops
    }
}
