//! A [`MemoryKeyline`] that fails an insert on demand, to test what a
//! caller does when its store refuses a write partway through an operation,
//! or reports a failure for a write it made.
//!
//! ```
//! use future_form::Sendable;
//! use keyline::contract::Keyline;
//! use keyline_memory::failing::FailingKeyline;
//!
//! # futures::executor::block_on(async {
//! let store = FailingKeyline::<u64>::default();
//! store.trigger().fail_insert_after(1);
//! assert!(Keyline::<Sendable>::insert(&store, vec![]).await.is_ok());
//! assert!(Keyline::<Sendable>::insert(&store, vec![]).await.is_err());
//! assert!(Keyline::<Sendable>::insert(&store, vec![]).await.is_ok(), "fails once");
//! # });
//! ```

use crate::MemoryKeyline;
use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};
use core::{
    fmt,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};
use future_form::{future_form, FutureForm, Local, Sendable};
use keyhive_codec::traits::{Decode, Encode};
use keyhive_crypto::{digest::Digest, identifier::Identifier};
use keyline::{
    certificate::{CertificateId, VerifiedCertificate},
    contract::{CertificateSet, Keyline, Query, Version},
    delegation::Delegation,
    power::Power,
    revocation::RevocationId,
};

/// A [`MemoryKeyline`] whose [`Trigger`] can make one insert fail, with or
/// without writing its batch. Queries always succeed.
#[derive(Debug, Default)]
pub struct FailingKeyline<W> {
    inner: MemoryKeyline<W>,
    trigger: Trigger,
}

impl<W> FailingKeyline<W> {
    /// A handle that arms this store, kept by a test after the store has
    /// moved into whatever uses it.
    pub fn trigger(&self) -> Trigger {
        self.trigger.clone()
    }
}

#[future_form(Sendable where W: Send + Sync, Local)]
impl<F: FutureForm, W: Encode + Decode> Keyline<F> for FailingKeyline<W> {
    type RetentionWatermark = W;
    type Error = InjectedFailure;

    fn version(&self) -> F::Future<'_, Result<Version, InjectedFailure>> {
        F::from_future(async move { Ok(lift(Keyline::<F>::version(&self.inner).await)) })
    }

    fn insert(
        &self,
        batch: Vec<VerifiedCertificate<W>>,
    ) -> F::Future<'_, Result<Version, InjectedFailure>> {
        F::from_future(async move {
            match self.trigger.fires() {
                None => Ok(lift(Keyline::<F>::insert(&self.inner, batch).await)),
                Some(Failure::Refuse) => Err(InjectedFailure),
                Some(Failure::AfterWriting) => {
                    lift(Keyline::<F>::insert(&self.inner, batch).await);
                    Err(InjectedFailure)
                }
            }
        })
    }

    fn contains(&self, cert: CertificateId) -> Query<'_, F, bool, InjectedFailure> {
        F::from_future(async move { Ok(lift(Keyline::<F>::contains(&self.inner, cert).await)) })
    }

    fn get(
        &self,
        cert: CertificateId,
    ) -> Query<'_, F, Option<VerifiedCertificate<W>>, InjectedFailure> {
        F::from_future(async move { Ok(lift(Keyline::<F>::get(&self.inner, cert).await)) })
    }

    fn certificates(&self) -> Query<'_, F, Vec<VerifiedCertificate<W>>, InjectedFailure> {
        F::from_future(async move { Ok(lift(Keyline::<F>::certificates(&self.inner).await)) })
    }

    fn revocations_of(
        &self,
        delegation: Digest<Delegation>,
    ) -> Query<'_, F, BTreeSet<Digest<RevocationId>>, InjectedFailure> {
        F::from_future(async move {
            Ok(lift(
                Keyline::<F>::revocations_of(&self.inner, delegation).await,
            ))
        })
    }

    fn delegations_to(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> Query<'_, F, BTreeMap<Digest<Delegation>, (Identifier, Delegation)>, InjectedFailure> {
        F::from_future(async move {
            Ok(lift(
                Keyline::<F>::delegations_to(&self.inner, subject, audience).await,
            ))
        })
    }

    fn effective_power(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> Query<'_, F, Option<Power>, InjectedFailure> {
        F::from_future(async move {
            Ok(lift(
                Keyline::<F>::effective_power(&self.inner, subject, audience).await,
            ))
        })
    }

    fn members(
        &self,
        subject: Identifier,
    ) -> Query<'_, F, BTreeMap<Identifier, Power>, InjectedFailure> {
        F::from_future(async move { Ok(lift(Keyline::<F>::members(&self.inner, subject).await)) })
    }

    fn members_for_subset(
        &self,
        subset: BTreeSet<CertificateId>,
        subject: Identifier,
    ) -> Query<'_, F, BTreeMap<Identifier, Power>, InjectedFailure> {
        F::from_future(async move {
            Ok(lift(
                Keyline::<F>::members_for_subset(&self.inner, subset, subject).await,
            ))
        })
    }

    fn subjects(&self) -> Query<'_, F, BTreeSet<Identifier>, InjectedFailure> {
        F::from_future(async move { Ok(lift(Keyline::<F>::subjects(&self.inner).await)) })
    }

    fn is_live(&self, delegation: Digest<Delegation>) -> Query<'_, F, bool, InjectedFailure> {
        F::from_future(
            async move { Ok(lift(Keyline::<F>::is_live(&self.inner, delegation).await)) },
        )
    }

    fn conveyed_power(
        &self,
        delegation: Digest<Delegation>,
    ) -> Query<'_, F, Option<Power>, InjectedFailure> {
        F::from_future(async move {
            Ok(lift(
                Keyline::<F>::conveyed_power(&self.inner, delegation).await,
            ))
        })
    }

    fn positive_power(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> Query<'_, F, Option<Power>, InjectedFailure> {
        F::from_future(async move {
            Ok(lift(
                Keyline::<F>::positive_power(&self.inner, subject, audience).await,
            ))
        })
    }

    fn closure(
        &self,
        subject: Identifier,
    ) -> Query<'_, F, Vec<VerifiedCertificate<W>>, InjectedFailure> {
        F::from_future(async move { Ok(lift(Keyline::<F>::closure(&self.inner, subject).await)) })
    }

    fn digest(&self) -> Query<'_, F, Digest<CertificateSet>, InjectedFailure> {
        F::from_future(async move { Ok(lift(Keyline::<F>::digest(&self.inner).await)) })
    }
}

/// Arms a [`FailingKeyline`]. Clones share one countdown.
#[derive(Debug, Clone)]
pub struct Trigger(Arc<Armed>);

impl Trigger {
    /// Disarmed.
    const NEVER: usize = usize::MAX;

    /// Let `inserts` more inserts through, then fail the next one, once,
    /// without writing its batch.
    pub fn fail_insert_after(&self, inserts: usize) {
        self.arm(inserts, false);
    }

    /// Let `inserts` more inserts through, then write the next one's batch
    /// and report a failure anyway, once, as a store that loses its
    /// acknowledgement does.
    pub fn fail_insert_after_writing(&self, inserts: usize) {
        self.arm(inserts, true);
    }

    fn arm(&self, inserts: usize, writes: bool) {
        self.0.writes.store(writes, Ordering::SeqCst);
        self.0.left.store(inserts, Ordering::SeqCst);
    }

    /// How this insert fails, if it does, counting it down.
    fn fires(&self) -> Option<Failure> {
        let previous = self
            .0
            .left
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| match left {
                Self::NEVER => None,
                0 => Some(Self::NEVER),
                n => Some(n - 1),
            });
        (previous == Ok(0)).then(|| {
            if self.0.writes.load(Ordering::SeqCst) {
                Failure::AfterWriting
            } else {
                Failure::Refuse
            }
        })
    }
}

impl Default for Trigger {
    fn default() -> Self {
        Self(Arc::new(Armed {
            left: AtomicUsize::new(Self::NEVER),
            writes: AtomicBool::new(false),
        }))
    }
}

/// A [`Trigger`]'s countdown, and whether the insert it fails writes first.
#[derive(Debug)]
struct Armed {
    left: AtomicUsize,
    writes: AtomicBool,
}

/// How an insert a [`Trigger`] fires on fails.
enum Failure {
    /// Nothing is written.
    Refuse,

    /// The batch is written.
    AfterWriting,
}

/// The insert a [`Trigger`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InjectedFailure;

impl fmt::Display for InjectedFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("injected failure")
    }
}

impl core::error::Error for InjectedFailure {}

/// The in-memory store never fails.
fn lift<T>(result: Result<T, core::convert::Infallible>) -> T {
    match result {
        Ok(value) => value,
        Err(never) => match never {},
    }
}
