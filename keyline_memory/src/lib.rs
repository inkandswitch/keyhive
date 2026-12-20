//! In-memory implementations of [`Keyline`].
//!
//! [`MemoryKeyline`] evaluates each query over its subject's closure and
//! caches the result per subject, so an insert costs only the subjects it
//! touches. [`reference::ReferenceKeyline`] evaluates the whole set, and is
//! the simple reference every backend must agree with; [`MemoryKeyline`] is
//! checked against it.
//!
//! A query takes the read lock to find its subject's [`View`]. If there is
//! none, it takes the write lock to make one: the subject's positive row and
//! its closure's certificates, built from cached rows where it can, and by
//! the reference's whole-set search where subjects reach each other in a
//! cycle. It releases the lock before evaluating the closure, so those
//! evaluations run concurrently and a query never waits on another's
//! evaluation; it can wait on another's view being made.
//!
//! Each lock is a leaf: it is taken and released inside each method, held
//! only for straight-line work, and never handed to a caller, so it cannot
//! deadlock. `async-lock`'s `RwLock` is write-preferring, so a stream of
//! queries cannot starve an insert. Every future resolves on its first poll
//! unless another task holds the lock.
//!
//! # `no_std` support
//!
//! `no_std` with `alloc`. The `std` feature (default) switches the
//! evaluators' maps to `HashMap`/`HashSet`.
//!
//! [`View`]: state::View

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

mod collections;
#[cfg(feature = "test_utils")]
pub mod failing;
pub mod reference;
pub mod state;

use crate::state::{State, View};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};
use async_lock::RwLock;
use core::convert::Infallible;
use future_form::{future_form, FutureForm, Local, Sendable};
use keyhive_codec::traits::{Decode, Encode};
use keyhive_crypto::{digest::Digest, identifier::Identifier};
use keyline::{
    certificate::{CertificateId, VerifiedCertificate},
    contract::{CertificateSet, Keyline, Query, Version, Versioned},
    delegation::Delegation,
    power::Power,
    revocation::RevocationId,
};

/// An in-memory [`Keyline`] that caches evaluations per subject: a
/// [`State`] behind an `RwLock`.
#[derive(Debug)]
pub struct MemoryKeyline<W> {
    state: RwLock<State<W>>,
}

impl<W> MemoryKeyline<W> {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// The set and its views.
    pub fn into_state(self) -> State<W> {
        self.state.into_inner()
    }

    /// Read the state and answer with the version it was read at.
    async fn read<T, G: FnOnce(&State<W>) -> T>(
        &self,
        query: G,
    ) -> Result<Versioned<T>, Infallible> {
        let state = self.state.read().await;
        Ok(Versioned {
            version: state.version(),
            value: query(&state),
        })
    }

    /// `subject`'s view and the version it was made at, making it under the
    /// write lock if there is none.
    async fn view(&self, subject: Identifier) -> (Version, Arc<View<W>>) {
        {
            let state = self.state.read().await;
            if let Some(view) = state.cached(subject) {
                return (state.version(), view);
            }
        }
        let mut state = self.state.write().await;
        (state.version(), state.view(subject))
    }

    /// Answer from `subject`'s view, after releasing the lock.
    async fn about<T, G: FnOnce(&View<W>) -> T>(
        &self,
        subject: Identifier,
        query: G,
    ) -> Result<Versioned<T>, Infallible> {
        let (version, view) = self.view(subject).await;
        Ok(Versioned {
            version,
            value: query(&view),
        })
    }

    /// Answer about `delegation` from its subject's view; `absent` if the set
    /// does not hold it.
    async fn about_delegation<T, G: FnOnce(&View<W>) -> T>(
        &self,
        delegation: Digest<Delegation>,
        absent: T,
        query: G,
    ) -> Result<Versioned<T>, Infallible> {
        let Versioned { version, value } = self.read(|s| s.subject_of(&delegation)).await?;
        match value {
            Some(subject) => self.about(subject, query).await,
            None => Ok(Versioned {
                version,
                value: absent,
            }),
        }
    }
}

// Manual: the derive would add a spurious `W: Default` bound.
impl<W> Default for MemoryKeyline<W> {
    fn default() -> Self {
        State::default().into()
    }
}

impl<W> From<State<W>> for MemoryKeyline<W> {
    fn from(state: State<W>) -> Self {
        MemoryKeyline {
            state: RwLock::new(state),
        }
    }
}

#[future_form(Sendable where W: Send + Sync, Local)]
impl<F: FutureForm, W: Encode + Decode> Keyline<F> for MemoryKeyline<W> {
    type RetentionWatermark = W;
    type Error = Infallible;

    fn version(&self) -> F::Future<'_, Result<Version, Infallible>> {
        F::from_future(async move { Ok(self.state.read().await.version()) })
    }

    fn insert(
        &self,
        batch: Vec<VerifiedCertificate<W>>,
    ) -> F::Future<'_, Result<Version, Infallible>> {
        F::from_future(async move { Ok(self.state.write().await.insert_all(batch)) })
    }

    fn contains(&self, cert: CertificateId) -> Query<'_, F, bool, Infallible> {
        F::from_future(self.read(move |s| s.contains(&cert)))
    }

    fn get(&self, cert: CertificateId) -> Query<'_, F, Option<VerifiedCertificate<W>>, Infallible> {
        F::from_future(self.read(move |s| s.get(&cert)))
    }

    fn certificates(&self) -> Query<'_, F, Vec<VerifiedCertificate<W>>, Infallible> {
        F::from_future(self.read(State::certificates))
    }

    fn revocations_of(
        &self,
        delegation: Digest<Delegation>,
    ) -> Query<'_, F, BTreeSet<Digest<RevocationId>>, Infallible> {
        F::from_future(self.read(move |s| s.revocations_of(&delegation)))
    }

    fn delegations_to(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> Query<'_, F, BTreeMap<Digest<Delegation>, (Identifier, Delegation)>, Infallible> {
        F::from_future(self.read(move |s| s.delegations_to(subject, audience)))
    }

    fn effective_power(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> Query<'_, F, Option<Power>, Infallible> {
        F::from_future(self.about(subject, move |v| v.effective_power(audience)))
    }

    fn members(
        &self,
        subject: Identifier,
    ) -> Query<'_, F, BTreeMap<Identifier, Power>, Infallible> {
        F::from_future(self.about(subject, View::members))
    }

    fn members_for_subset(
        &self,
        subset: BTreeSet<CertificateId>,
        subject: Identifier,
    ) -> Query<'_, F, BTreeMap<Identifier, Power>, Infallible> {
        F::from_future(async move {
            let Versioned { version, value } = self.read(|s| s.subset(&subset)).await?;
            Ok(Versioned {
                version,
                value: { value }.members(subject),
            })
        })
    }

    fn subjects(&self) -> Query<'_, F, BTreeSet<Identifier>, Infallible> {
        F::from_future(self.read(State::subjects))
    }

    fn is_live(&self, delegation: Digest<Delegation>) -> Query<'_, F, bool, Infallible> {
        F::from_future(self.about_delegation(delegation, false, move |v| v.is_live(&delegation)))
    }

    fn conveyed_power(
        &self,
        delegation: Digest<Delegation>,
    ) -> Query<'_, F, Option<Power>, Infallible> {
        F::from_future(
            self.about_delegation(delegation, None, move |v| v.conveyed_power(&delegation)),
        )
    }

    fn positive_power(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> Query<'_, F, Option<Power>, Infallible> {
        F::from_future(self.about(subject, move |v| v.positive_power(audience)))
    }

    fn closure(
        &self,
        subject: Identifier,
    ) -> Query<'_, F, Vec<VerifiedCertificate<W>>, Infallible> {
        F::from_future(self.about(subject, View::closure))
    }

    fn digest(&self) -> Query<'_, F, Digest<CertificateSet>, Infallible> {
        F::from_future(self.read(State::digest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyline::test_utils::conformance::Polled;

    mod local {
        use super::*;
        keyline::keyline_conformance!(Polled<MemoryKeyline<()>, Local>);
    }

    #[test]
    fn state_accessors() {
        use keyline::{
            revocation::Revocation,
            test_utils::{
                assume_verified,
                conformance::{d, r, ALICE, CAROL, DOC, MEMBERS, OWNERS},
                Issued,
            },
        };

        assert!(State::<()>::new().is_empty());

        let root = d(DOC, OWNERS, DOC, Power::Admin);
        let alice_member = d(CAROL, ALICE, MEMBERS, Power::Admin);
        let mut state = State::<()>::new();
        assert_eq!(state.version(), Version::INITIAL);
        let v = state.insert_all([root, alice_member].map(assume_verified));
        assert_eq!(state.len(), 2);
        assert!(!state.is_empty());
        assert!(state.get(&root.digest().into()).is_some());
        assert_eq!(state.subject_of(&root.digest()), Some(root.payload.subject));

        // A batch of duplicates leaves the version, and so the caches, alone.
        let digest = state.digest();
        assert_eq!(state.insert_all([assume_verified(root)]), v);
        assert!(!state.insert(assume_verified(root)));
        assert_eq!(state.digest(), digest);

        let revocation: Issued<Revocation<()>> = r(CAROL, &alice_member);
        assert!(state.insert(assume_verified(revocation.clone())));
        assert!(state.version() > v);
        assert_eq!(state.len(), 3, "two delegations and a revocation");
        assert!(state
            .get(&CertificateId::Revocation(revocation.digest().coerce()))
            .is_some());
        assert_ne!(state.digest(), digest, "the digest follows the set");

        let keyline: MemoryKeyline<()> = state.clone().into();
        assert_eq!(keyline.into_state().digest(), state.digest());
    }

    /// Asking about identifiers no delegation is about keeps nothing.
    #[test]
    fn unnamed_subjects_leave_no_views() {
        use keyline::test_utils::{
            assume_verified,
            conformance::{d, DOC, OWNERS},
            id,
        };

        let mut state = State::<()>::new();
        state.insert(assume_verified(d(DOC, OWNERS, DOC, Power::Admin)));
        let before = alloc::format!("{state:?}");
        for n in 100..=200 {
            assert!(state.members(id(n)).is_empty());
            assert_eq!(state.positive_power(id(n), id(n)), Some(Power::Admin));
            assert!(state.closure(id(n)).is_empty());
        }
        assert_eq!(alloc::format!("{state:?}"), before, "no views kept");
    }

    /// A store made from a subset of another counts the revocations in it:
    /// `members_for_subset` answers as a store holding only the subset.
    #[test]
    fn a_subset_counts_its_revocations() {
        use keyline::test_utils::{
            assume_verified,
            conformance::{d, r, ALICE, CAROL, DOC, OWNERS},
            id,
        };

        let share = d(ALICE, CAROL, DOC, Power::Edit);
        let certs = [
            assume_verified(d(DOC, OWNERS, DOC, Power::Admin)),
            assume_verified(d(OWNERS, ALICE, OWNERS, Power::Admin)),
            assume_verified(share),
            assume_verified(r::<()>(ALICE, &share)),
        ];
        let mut whole = State::<()>::new();
        whole.insert_all(certs.iter().cloned());
        let ids: alloc::vec::Vec<_> = certs.iter().map(VerifiedCertificate::id).collect();

        let mut subset = whole.subset(&ids);
        assert_eq!(subset.members(id(DOC)), whole.members(id(DOC)));
        assert!(
            !subset.members(id(DOC)).contains_key(&id(CAROL)),
            "Alice revoked Carol"
        );
    }

    /// A revocation by a key with no standing changes nothing, until a later
    /// delegation gives that key standing over the revoked share. The view
    /// made while the revocation was inert must not outlive that delegation.
    #[test]
    fn a_dormant_revocation_applies_once_its_issuer_has_standing() {
        use keyline::test_utils::{
            assume_verified,
            conformance::{d, r, ALICE, CAROL, DOC, EVE, OWNERS},
            id,
        };

        let share = d(ALICE, CAROL, DOC, Power::Edit);
        let steps = [
            alloc::vec![
                assume_verified(d(DOC, OWNERS, DOC, Power::Admin)),
                assume_verified(d(OWNERS, ALICE, OWNERS, Power::Admin)),
                assume_verified(share),
            ],
            alloc::vec![assume_verified(r::<()>(EVE, &share))],
            alloc::vec![assume_verified(d(ALICE, EVE, OWNERS, Power::Admin))],
        ];
        let mut fast = State::<()>::new();
        let mut reference = crate::reference::state::State::<()>::new();
        let mut seen = alloc::vec::Vec::new();
        for batch in steps {
            fast.insert_all(batch.iter().cloned());
            reference.insert_all(batch);
            let members = fast.members(id(DOC));
            assert_eq!(members, reference.members(id(DOC)));
            assert_eq!(
                fast.is_live(&share.digest()),
                reference.is_live(&share.digest())
            );
            seen.push(members.get(&id(CAROL)).copied());
        }
        assert_eq!(
            seen,
            [Some(Power::Edit), Some(Power::Edit), None],
            "Eve's revocation is inert, then applies"
        );
    }

    /// Groups nested deeper than one composition goes are handed to the
    /// reference's search, and agree with the reference.
    #[test]
    fn deep_nesting_agrees_with_the_reference() {
        use keyline::test_utils::{
            assume_verified,
            conformance::{d, ALICE},
            id,
        };

        // Groups 11 to 51, each a member of the next, with Alice in group 11.
        // Forty-one levels is deeper than a row composes before handing the
        // search to the reference, as long as no lower row is cached yet: so
        // the top group is asked first.
        let (bottom, top) = (11_u8, 51_u8);
        let mut certs = alloc::vec![assume_verified(d(bottom, ALICE, bottom, Power::Admin))];
        for g in bottom + 1..=top {
            certs.push(assume_verified(d(g, g - 1, g, Power::Admin)));
        }
        let mut fast = State::<()>::new();
        let mut reference = crate::reference::state::State::<()>::new();
        fast.insert_all(certs.iter().cloned());
        reference.insert_all(certs);

        assert!(
            fast.members(id(top)).contains_key(&id(ALICE)),
            "Alice reaches the top group"
        );
        for g in (bottom..=top).rev().map(id) {
            assert_eq!(fast.members(g), reference.members(g));
        }
    }

    mod sendable {
        use super::*;
        keyline::keyline_conformance!(Polled<MemoryKeyline<()>, Sendable>);
    }

    #[cfg(feature = "test_utils")]
    mod agrees_with_the_reference {
        use super::*;
        use crate::reference::ReferenceKeyline;
        use keyline::test_utils::{
            assume_verified,
            conformance::{
                gen::{ids, CertSet},
                laws, Harness,
            },
        };

        type Watermark = Vec<u8>;
        type Fast = Polled<MemoryKeyline<Watermark>, Local>;
        type Reference = Polled<ReferenceKeyline<Watermark>, Local>;

        #[test]
        fn matches_naive_oracle_with_watermark_bytes() {
            laws::matches_naive_oracle_with_revocations::<Fast>();
        }

        #[test]
        fn matches_threshold_oracle_with_watermark_bytes() {
            laws::matches_threshold_oracle::<Fast>();
        }

        #[test]
        fn retain_with_bytes_is_inert() {
            laws::retain_is_inert::<Fast>();
        }

        /// After every insert, one certificate at a time, every query the
        /// stores answer from an evaluation agrees. Queries run between
        /// inserts, so views made at one version meet inserts that must
        /// drop them.
        #[test]
        fn after_every_insert() {
            bolero::check!()
                .with_generator(keyhive_codec::laws::arbitrary::<CertSet<Watermark>>())
                .for_each(|set| {
                    let mut fast = Harness::<Fast>::default();
                    let mut reference = Harness::<Reference>::default();
                    for cert in &set.certs {
                        fast.insert(assume_verified(cert.clone()));
                        reference.insert(assume_verified(cert.clone()));
                        for s in ids() {
                            assert_eq!(fast.members(s), reference.members(s), "members({s})");
                            assert_eq!(fast.closure(s), reference.closure(s), "closure({s})");
                            for x in ids() {
                                assert_eq!(
                                    fast.positive_power(s, x),
                                    reference.positive_power(s, x),
                                    "positive_power({s}, {x})"
                                );
                                assert_eq!(
                                    fast.effective_power(s, x),
                                    reference.effective_power(s, x),
                                    "effective_power({s}, {x})"
                                );
                            }
                        }
                        for d in set.delegations() {
                            let h = d.digest();
                            assert_eq!(fast.is_live(&h), reference.is_live(&h), "is_live");
                            assert_eq!(
                                fast.conveyed_power(&h),
                                reference.conveyed_power(&h),
                                "conveyed_power"
                            );
                        }
                        assert_eq!(fast.digest(), reference.digest(), "digest");
                    }
                });
        }
    }
}
