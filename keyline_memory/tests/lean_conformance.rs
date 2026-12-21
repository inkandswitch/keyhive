//! The conformance scenarios, answered by the Lean model.
//!
//! [`ModelKeyline`] keeps its certificates in a [`ReferenceKeyline`] and
//! answers every evaluation query (`effective_power`, `members`,
//! `members_for_subset`, `is_live`, `conveyed_power`, `positive_power`, and
//! the nodes of `closure`) by asking `keyline-oracle`, the model's value form
//! compiled to a process. Storage queries (insertion reports, digests,
//! listings, `retain`) go to the store, because the model has none. So every
//! evaluation a scenario asserts is the model's answer, and the Lean copy of
//! the scenarios in `formal/lean/Keyline/Scenarios.lean` is no longer the
//! only check that the model agrees with them.
//!
//! The laws are left out: they compare a backend with `oracle::naive`, which
//! `keyline/tests/lean_oracle.rs` already does for the model directly.
//!
//! Ignored by default because it needs the Lean binary. `lean:check` in the
//! dev shell builds it and runs this test with `KEYLINE_LEAN_ORACLE` set.

#![cfg(feature = "test_utils")]

use future_form::{FutureForm, Local};
use keyhive_crypto::{digest::Digest, identifier::Identifier};
use keyline::{
    certificate::{CertificateId, VerifiedCertificate},
    contract::{CertificateSet, Keyline, Query, Version, Versioned},
    delegation::Delegation,
    power::Power,
    revocation::RevocationId,
    test_utils::{conformance::oracle::lean, Issued},
};
use keyline_memory::reference::ReferenceKeyline;
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::Infallible,
};

/// A [`Keyline`] whose evaluation is the Lean model's.
#[derive(Debug, Default)]
struct ModelKeyline {
    store: ReferenceKeyline<()>,
}

type Store = ReferenceKeyline<()>;

impl ModelKeyline {
    /// Ask the model about the whole set, at the store's current version.
    async fn ask<T, G: FnOnce(&Model) -> T>(&self, query: G) -> Result<Versioned<T>, Infallible> {
        let certs = <Store as Keyline<Local>>::certificates(&self.store).await?;
        Ok(certs.map(|certs| query(&Model::of(certs))))
    }
}

impl Keyline<Local> for ModelKeyline {
    type RetentionWatermark = ();
    type Error = Infallible;

    fn version(&self) -> <Local as FutureForm>::Future<'_, Result<Version, Infallible>> {
        <Store as Keyline<Local>>::version(&self.store)
    }

    fn insert(
        &self,
        batch: Vec<VerifiedCertificate<()>>,
    ) -> <Local as FutureForm>::Future<'_, Result<Version, Infallible>> {
        <Store as Keyline<Local>>::insert(&self.store, batch)
    }

    fn contains(&self, cert: CertificateId) -> Query<'_, Local, bool, Infallible> {
        <Store as Keyline<Local>>::contains(&self.store, cert)
    }

    fn get(
        &self,
        cert: CertificateId,
    ) -> Query<'_, Local, Option<VerifiedCertificate<()>>, Infallible> {
        <Store as Keyline<Local>>::get(&self.store, cert)
    }

    fn certificates(&self) -> Query<'_, Local, Vec<VerifiedCertificate<()>>, Infallible> {
        <Store as Keyline<Local>>::certificates(&self.store)
    }

    fn revocations_of(
        &self,
        delegation: Digest<Delegation>,
    ) -> Query<'_, Local, BTreeSet<Digest<RevocationId>>, Infallible> {
        <Store as Keyline<Local>>::revocations_of(&self.store, delegation)
    }

    fn delegations_to(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> Query<'_, Local, BTreeMap<Digest<Delegation>, (Identifier, Delegation)>, Infallible> {
        <Store as Keyline<Local>>::delegations_to(&self.store, subject, audience)
    }

    fn effective_power(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> Query<'_, Local, Option<Power>, Infallible> {
        Local::from_future(self.ask(move |m| m.power(subject, audience)))
    }

    fn members(
        &self,
        subject: Identifier,
    ) -> Query<'_, Local, BTreeMap<Identifier, Power>, Infallible> {
        Local::from_future(self.ask(move |m| m.members(subject)))
    }

    fn members_for_subset(
        &self,
        subset: BTreeSet<CertificateId>,
        subject: Identifier,
    ) -> Query<'_, Local, BTreeMap<Identifier, Power>, Infallible> {
        Local::from_future(self.ask(move |m| m.subset(&subset).members(subject)))
    }

    fn subjects(&self) -> Query<'_, Local, BTreeSet<Identifier>, Infallible> {
        <Store as Keyline<Local>>::subjects(&self.store)
    }

    fn is_live(&self, delegation: Digest<Delegation>) -> Query<'_, Local, bool, Infallible> {
        Local::from_future(self.ask(move |m| m.answer.live.contains(&delegation)))
    }

    fn conveyed_power(
        &self,
        delegation: Digest<Delegation>,
    ) -> Query<'_, Local, Option<Power>, Infallible> {
        Local::from_future(self.ask(move |m| m.answer.caps.get(&delegation).copied()))
    }

    fn positive_power(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> Query<'_, Local, Option<Power>, Infallible> {
        Local::from_future(self.ask(move |m| m.positive_power(subject, audience)))
    }

    fn closure(
        &self,
        subject: Identifier,
    ) -> Query<'_, Local, Vec<VerifiedCertificate<()>>, Infallible> {
        Local::from_future(self.ask(move |m| m.closure(subject)))
    }

    fn digest(&self) -> Query<'_, Local, Digest<CertificateSet>, Infallible> {
        <Store as Keyline<Local>>::digest(&self.store)
    }
}

/// A set and the model's answer about it.
struct Model {
    certs: Vec<VerifiedCertificate<()>>,
    answer: lean::Answer,
}

impl Model {
    fn of(certs: Vec<VerifiedCertificate<()>>) -> Self {
        let mut delegations = Vec::new();
        let mut revocations = Vec::new();
        for cert in &certs {
            match cert {
                VerifiedCertificate::Delegation(v) => delegations.push(Issued {
                    issuer: v.issuer(),
                    payload: *v.payload(),
                }),
                VerifiedCertificate::Revocation(v) => {
                    revocations.push((v.issuer(), v.payload().revoke));
                }
            }
        }
        let answer = lean::evaluate([], &delegations, &revocations);
        Model { certs, answer }
    }

    /// The model's answer about the certificates in `subset`.
    fn subset(&self, subset: &BTreeSet<CertificateId>) -> Self {
        Model::of(
            self.certs
                .iter()
                .filter(|c| subset.contains(&c.id()))
                .cloned()
                .collect(),
        )
    }

    /// `Admin` over oneself, whether or not the set mentions one.
    fn power(&self, subject: Identifier, audience: Identifier) -> Option<Power> {
        if subject == audience {
            return Some(Power::Admin);
        }
        self.answer.levels.get(&(subject, audience)).copied()
    }

    fn members(&self, subject: Identifier) -> BTreeMap<Identifier, Power> {
        self.answer
            .levels
            .iter()
            .filter(|((s, x), _)| *s == subject && *x != subject)
            .map(|((_, x), p)| (*x, *p))
            .collect()
    }

    fn positive_power(&self, subject: Identifier, audience: Identifier) -> Option<Power> {
        if subject == audience {
            return Some(Power::Admin);
        }
        self.answer.reaches.get(&(subject, audience)).copied()
    }

    /// The delegations about every node with standing over `subject` in the
    /// positive graph, `subject` included, and the revocations naming them,
    /// in [`CertificateId`] order.
    fn closure(&self, subject: Identifier) -> Vec<VerifiedCertificate<()>> {
        let nodes: BTreeSet<Identifier> = self
            .answer
            .reaches
            .keys()
            .filter(|(s, _)| *s == subject)
            .map(|(_, x)| *x)
            .chain([subject])
            .collect();
        let about = |v: &VerifiedCertificate<()>| match v {
            VerifiedCertificate::Delegation(d) => {
                Some(d.digest()).filter(|_| nodes.contains(&d.payload().subject))
            }
            VerifiedCertificate::Revocation(_) => None,
        };
        let delegations: BTreeSet<Digest<Delegation>> =
            self.certs.iter().filter_map(about).collect();
        let mut closure: Vec<_> = self
            .certs
            .iter()
            .filter(|c| match c {
                VerifiedCertificate::Delegation(d) => delegations.contains(&d.digest()),
                VerifiedCertificate::Revocation(r) => delegations.contains(&r.payload().revoke),
            })
            .cloned()
            .collect();
        closure.sort_by_key(VerifiedCertificate::id);
        closure
    }
}

mod scenarios {
    use super::ModelKeyline;
    use future_form::Local;
    use keyline::test_utils::conformance::Polled;

    keyline::keyline_conformance!(
        scenarios: Polled<ModelKeyline, Local>,
        #[ignore = "needs the Lean oracle binary; run `lean:check`"],
    );
}
