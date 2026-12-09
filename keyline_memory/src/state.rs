//! [`State`]: a certificate set evaluated per subject, over that subject's
//! closure.
//!
//! The reference [`crate::reference::state::State`] evaluates every subject
//! on the replica after each insert, so one query after one insert costs what
//! the whole replica costs. Here a query about `s` evaluates only `closure(s)`,
//! which is sufficient for every answer about `s` (the
//! `closure_is_sufficient` law), and keeps the result as a [`View`] of `s`.
//!
//! A view depends on its closure's nodes: every node with standing over `s`
//! in the positive graph. Only a delegation about one of those nodes, or a
//! revocation of such a delegation, can change an answer about `s`, so an
//! insert drops only the views that hold the node it touches. A view of a
//! document survives inserts about every other document. Positive rows
//! ignore revocations, so a revocation drops views and keeps rows.
//!
//! A revocation applies only if its issuer has standing over the subject of
//! the delegation it names, and that subject's row is part of the closure's.
//! A closure holding no revocation by an issuer in its row needs no
//! evaluation: every grounded delegation in it is live at its own power, so
//! its members are its positive row. A revocation by a key without standing,
//! such as an outsider's spam, keeps a closure on that path. A delegation
//! that later gives the issuer standing is about a node in the row, so it
//! drops the view, and the next view counts the revocation. Only a closure
//! holding a revocation by an issuer with standing is evaluated, by the
//! reference evaluator over a store holding only the closure, so the two
//! backends share one evaluation program.
//!
//! The set's digest and its full certificate list are each computed once per
//! version.
//!
//! Positive rows are cached per subject and shared between views, in a
//! graph whose identifiers are interned as array indexes. A row is composed
//! in one widest-path pass from the cached rows of the subjects it reaches,
//! made first; where subjects reach each other in a cycle, the reference's
//! fixed-point search makes it.

mod graph;

use crate::{
    collections::{Map, Set},
    reference::state::State as Reference,
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};
use core::fmt;
use graph::{level, Graph, Node};
use keyhive_crypto::{digest::Digest, identifier::Identifier, verified::Verified};
use keyline::{
    certificate::{Certificate, CertificateId, VerifiedCertificate},
    contract::{CertificateSet, Version},
    delegation::Delegation,
    power::Power,
    revocation::RevocationId,
};
use once_cell::race::OnceBox;
use tracing::instrument;

/// A certificate set whose queries evaluate one subject's closure, cached
/// per subject.
///
/// Inserts take `&mut self`. A query about a subject takes `&mut self` the
/// first time after an insert that touches its closure, to make its
/// [`View`]; [`State::cached`] reads a view that already exists.
pub struct State<W> {
    /// The certificates and their indexes. Never evaluated as a whole.
    store: Reference<W>,

    /// One view per subject queried since the last insert that touched its
    /// closure.
    views: Map<Identifier, Arc<View<W>>>,

    /// The positive graph over interned identifiers, with every cached row
    /// and which rows each node's delegations drop.
    graph: Graph,

    /// `subject -> issuers of the revocations naming a delegation about
    /// it`. A revocation can apply to a closure only if its issuer has
    /// standing there, so a view checks these issuers against its row.
    revokers: Map<Identifier, Set<Identifier>>,

    /// Counts the inserts that changed the set.
    version: Version,

    /// The digest of the set, until the next insert that changes it.
    digest: OnceBox<Digest<CertificateSet>>,

    /// Every certificate in id order, until the next insert that changes the
    /// set.
    certificates: OnceBox<Vec<Certificate<W>>>,
}

impl<W> State<W> {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many certificates are in the set.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// The version of the set: [`Version::INITIAL`] when empty, and one more
    /// for every insert that added a certificate.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Add a batch of certificates. Returns the version after.
    ///
    /// A delegation drops the rows and views that hold its subject. A
    /// revocation drops only the views: positive rows ignore revocations.
    /// The version moves only if the batch added a certificate.
    pub fn insert_all<I: IntoIterator<Item = VerifiedCertificate<W>>>(
        &mut self,
        batch: I,
    ) -> Version {
        let mut added = false;
        for cert in batch {
            match &cert {
                VerifiedCertificate::Delegation(v) => {
                    let (h, issuer, d) = (v.digest(), v.issuer(), *v.payload());
                    if !self.store.insert(cert) {
                        continue;
                    }
                    // A revocation can arrive before the delegation it names.
                    let early: Vec<Identifier> = self.store.revokers_of(&h).collect();
                    if !early.is_empty() {
                        self.revokers.entry(d.subject).or_default().extend(early);
                    }
                    let node = self
                        .graph
                        .add_delegation(d.subject, issuer, d.audience, d.power);
                    for dropped in self.graph.invalidate(node) {
                        self.views.remove(&self.graph.name(dropped));
                    }
                }
                VerifiedCertificate::Revocation(v) => {
                    let issuer = v.issuer();
                    let target = self
                        .store
                        .delegation(&v.payload().revoke)
                        .map(|d| d.payload().subject);
                    if !self.store.insert(cert) {
                        continue;
                    }
                    if let Some(subject) = target {
                        self.revokers.entry(subject).or_default().insert(issuer);
                        self.drop_views(subject);
                    }
                }
            }
            added = true;
        }
        if added {
            self.version = self.version.next();
            self.digest = OnceBox::new();
            self.certificates = OnceBox::new();
        }
        self.version
    }

    /// Add one certificate. Returns whether it was new.
    pub fn insert(&mut self, cert: VerifiedCertificate<W>) -> bool {
        let before = self.version;
        self.insert_all([cert]) != before
    }

    /// `subject`'s view without making one: the current one, or, for a
    /// subject no delegation is about, a view made now and not kept.
    ///
    /// Such a subject's row is itself alone and its closure is empty, so its
    /// view costs nothing to make. Keeping none means asking about
    /// identifiers the set never names grows nothing.
    pub fn cached(&self, subject: Identifier) -> Option<Arc<View<W>>> {
        if let Some(view) = self.views.get(&subject) {
            return Some(Arc::clone(view));
        }
        let named = self
            .graph
            .node(&subject)
            .is_some_and(|n| self.graph.is_subject(n));
        (!named).then(|| {
            Arc::new(View {
                subject,
                revocations: false,
                row: Box::new([(subject, Power::Admin)]),
                reaches: Map::new(),
                certificates: Vec::new(),
                closure: OnceBox::new(),
                members: OnceBox::new(),
            })
        })
    }

    /// `subject`'s view, made now if none is current.
    #[instrument(level = "trace", skip(self), fields(%subject))]
    pub fn view(&mut self, subject: Identifier) -> Arc<View<W>> {
        if let Some(view) = self.cached(subject) {
            return view;
        }
        let node = self.graph.intern(subject);
        let row = self.row(node);
        let subjects: Vec<Identifier> = row
            .iter()
            .filter(|(n, _)| self.graph.is_subject(*n))
            .map(|(n, _)| self.graph.name(*n))
            .collect();
        let mut ids = self.store.certificates_about(&subjects);
        ids.sort_unstable();
        let certificates = ids
            .iter()
            .filter_map(|id| self.store.verified(id))
            .collect();
        // A revocation applies only if its issuer has standing over the
        // revoked delegation's subject, whose row is part of this one. A
        // delegation that later gives the issuer standing is about a node in
        // this row, so it drops this view.
        let revocations = !self.revokers.is_empty()
            && subjects.iter().any(|s| {
                self.revokers.get(s).is_some_and(|issuers| {
                    issuers
                        .iter()
                        .filter_map(|k| self.graph.node(k))
                        .any(|k| level(&row, k).is_some())
                })
            });
        // Only an evaluation reads stratum 1, and a closure without
        // revocations is never evaluated. Every subject in the closure is in
        // the row, and so has a row of its own.
        let reaches = if revocations {
            row.iter()
                .filter(|(n, _)| self.graph.is_subject(*n))
                .filter_map(|(n, _)| {
                    let sub = self.graph.cached_row(*n)?;
                    Some((self.graph.name(*n), self.named(&sub).into_iter().collect()))
                })
                .collect()
        } else {
            Map::new()
        };
        let row = self.named(&row).into_boxed_slice();
        let view = Arc::new(View {
            subject,
            revocations,
            row,
            reaches,
            certificates,
            closure: OnceBox::new(),
            members: OnceBox::new(),
        });
        self.views.insert(subject, Arc::clone(&view));
        view
    }

    /// `subject`'s positive row, made now if none is current. The graph
    /// composes it; where it gives up on a cycle, the reference's
    /// fixed-point search makes it, and every row that search finds is
    /// cached.
    fn row(&mut self, subject: Node) -> Arc<graph::Row> {
        if let Some(row) = self.graph.row(subject) {
            return row;
        }
        for (s, found) in self.store.positive_rows(self.graph.name(subject)) {
            let s = self.graph.intern(s);
            if self.graph.cached_row(s).is_none() {
                let mut row: Vec<(Node, Power)> = found
                    .into_iter()
                    .map(|(n, l)| (self.graph.intern(n), l))
                    .collect();
                row.sort_unstable_by_key(|(n, _)| *n);
                self.graph.cache_row(s, row);
            }
        }
        self.graph
            .cached_row(subject)
            .expect("a search has a row for its root")
    }

    /// `row` with each node's identifier, sorted by identifier.
    fn named(&self, row: &graph::Row) -> Vec<(Identifier, Power)> {
        let mut named: Vec<(Identifier, Power)> =
            row.iter().map(|(n, l)| (self.graph.name(*n), *l)).collect();
        named.sort_unstable_by_key(|(id, _)| *id);
        named
    }

    /// Whether a certificate with this identity is in the set.
    pub fn contains(&self, cert: &CertificateId) -> bool {
        self.store.contains(cert)
    }

    /// The certificate as received, if present.
    pub fn get(&self, cert: &CertificateId) -> Option<Certificate<W>> {
        self.store.get(cert)
    }

    /// Every certificate, in [`CertificateId`] order. Sorted once per
    /// version.
    pub fn certificates(&self) -> Vec<Certificate<W>> {
        self.certificates
            .get_or_init(|| Box::new(self.store.certificates()))
            .clone()
    }

    /// Revocations naming this delegation, covering or not.
    pub fn revocations_of(
        &self,
        delegation: &Digest<Delegation>,
    ) -> BTreeSet<Digest<RevocationId>> {
        self.store.revocations_of(delegation)
    }

    /// Every delegation from `subject` to `audience`, live or not, each with
    /// its issuer.
    pub fn delegations_to(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> BTreeMap<Digest<Delegation>, (Identifier, Delegation)> {
        self.store.delegations_to(subject, audience)
    }

    /// The subject of every delegation in the set.
    pub fn subjects(&self) -> BTreeSet<Identifier> {
        self.store.subjects()
    }

    /// The subject of `delegation`, if it is in the set.
    pub fn subject_of(&self, delegation: &Digest<Delegation>) -> Option<Identifier> {
        self.store
            .delegation(delegation)
            .map(|v| v.payload().subject)
    }

    /// A digest of the whole set, computed once per version.
    pub fn digest(&self) -> Digest<CertificateSet> {
        *self.digest.get_or_init(|| Box::new(self.store.digest()))
    }

    /// A new [`State`] holding the certificates in `certs` that this set
    /// holds, with no views.
    pub fn subset<'a, I: IntoIterator<Item = &'a CertificateId>>(&self, certs: I) -> Self {
        self.store.subset(certs).into()
    }

    /// `audience`'s live level over `subject`.
    pub fn effective_power(&mut self, subject: Identifier, audience: Identifier) -> Option<Power> {
        self.view(subject).effective_power(audience)
    }

    /// Every node but `subject` with a live route to it, with its level.
    pub fn members(&mut self, subject: Identifier) -> BTreeMap<Identifier, Power> {
        self.view(subject).members()
    }

    /// `audience`'s level over `subject` in the positive graph.
    pub fn positive_power(&mut self, subject: Identifier, audience: Identifier) -> Option<Power> {
        self.view(subject).positive_power(audience)
    }

    /// Whether `delegation` is live.
    pub fn is_live(&mut self, delegation: &Digest<Delegation>) -> bool {
        self.subject_of(delegation)
            .is_some_and(|s| self.view(s).is_live(delegation))
    }

    /// The level `delegation` conveys. Returns `None` if it is not live.
    pub fn conveyed_power(&mut self, delegation: &Digest<Delegation>) -> Option<Power> {
        let subject = self.subject_of(delegation)?;
        self.view(subject).conveyed_power(delegation)
    }

    /// The closure of `subject`, in [`CertificateId`] order.
    pub fn closure(&mut self, subject: Identifier) -> Vec<Certificate<W>> {
        self.view(subject).closure()
    }

    /// Drop every view whose row holds `node`, keeping the rows.
    fn drop_views(&mut self, node: Identifier) {
        let Some(node) = self.graph.node(&node) else {
            return;
        };
        let names: Vec<Identifier> = self
            .graph
            .dependents(node)
            .map(|s| self.graph.name(s))
            .collect();
        for name in names {
            self.views.remove(&name);
        }
    }
}

// Manual: the derive would add a spurious `W: Default` bound.
impl<W> Default for State<W> {
    fn default() -> Self {
        Reference::default().into()
    }
}

impl<W> From<Reference<W>> for State<W> {
    fn from(store: Reference<W>) -> Self {
        let mut revokers: Map<Identifier, Set<Identifier>> = Map::new();
        for (subject, issuer) in store.revokers() {
            revokers.entry(subject).or_default().insert(issuer);
        }
        let mut graph = Graph::default();
        for v in store.delegations() {
            let d = v.payload();
            graph.add_delegation(d.subject, v.issuer(), d.audience, d.power);
        }
        State {
            version: store.version(),
            store,
            views: Map::new(),
            graph,
            revokers,
            digest: OnceBox::new(),
            certificates: OnceBox::new(),
        }
    }
}

// Manual: every certificate is shared, so a clone copies pointers and needs
// no `W: Clone`. Views stay valid, since the set they read is the same.
impl<W> Clone for State<W> {
    fn clone(&self) -> Self {
        State {
            store: self.store.clone(),
            views: self.views.clone(),
            graph: self.graph.clone(),
            revokers: self.revokers.clone(),
            version: self.version,
            digest: OnceBox::new(),
            certificates: OnceBox::new(),
        }
    }
}

impl<W> fmt::Debug for State<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("certificates", &self.len())
            .field("version", &self.version)
            .field("views", &self.views.len())
            .finish_non_exhaustive()
    }
}

/// Everything about one subject at one version: its positive row and its
/// closure, evaluated on first use.
///
/// Immutable once made, so a query can read it after releasing whatever
/// lock guarded the [`State`] it came from.
pub struct View<W> {
    subject: Identifier,

    /// Whether the closure holds a revocation whose issuer has standing in
    /// the row: one that can apply. Without one, every grounded delegation
    /// is live at its own power, so liveness is the positive graph and the
    /// closure is never evaluated. Revocations by keys without standing,
    /// such as an outsider's, leave this false.
    revocations: bool,

    /// Every node with standing over `subject` in the positive graph, with
    /// its level, sorted by identifier; `subject` itself at `Admin`.
    row: Box<[(Identifier, Power)]>,

    /// The positive row of every subject in the closure, its stratum 1, if
    /// the closure holds a revocation; empty otherwise, since only an
    /// evaluation reads it.
    reaches: Map<Identifier, Map<Identifier, Power>>,

    /// `closure(subject)`, in [`CertificateId`] order.
    certificates: Vec<VerifiedCertificate<W>>,

    /// A store holding only `closure(subject)`, from the first query that
    /// needs liveness. Its evaluation is cached inside it.
    closure: OnceBox<Reference<W>>,

    /// The subject's members, from the first query that needs them.
    members: OnceBox<BTreeMap<Identifier, Power>>,
}

impl<W> View<W> {
    /// `audience`'s live level over the subject. The subject holds `Admin`
    /// over itself.
    pub fn effective_power(&self, audience: Identifier) -> Option<Power> {
        if audience == self.subject {
            return Some(Power::Admin);
        }
        self.live_members().get(&audience).copied()
    }

    /// Every node but the subject with a live route to it, with its level.
    pub fn members(&self) -> BTreeMap<Identifier, Power> {
        self.live_members().clone()
    }

    fn live_members(&self) -> &BTreeMap<Identifier, Power> {
        self.members.get_or_init(|| {
            Box::new(if self.revocations {
                self.evaluated().members(self.subject)
            } else {
                self.row
                    .iter()
                    .filter(|(n, _)| *n != self.subject)
                    .copied()
                    .collect()
            })
        })
    }

    /// The delegation with this digest, if the closure holds it.
    fn delegation(&self, h: &Digest<Delegation>) -> Option<&Verified<Delegation>> {
        let id = CertificateId::Delegation(*h);
        let at = self
            .certificates
            .binary_search_by(|c| c.id().cmp(&id))
            .ok()?;
        match &self.certificates[at] {
            VerifiedCertificate::Delegation(v) => Some(v),
            VerifiedCertificate::Revocation(_) => None,
        }
    }

    fn evaluated(&self) -> &Reference<W> {
        self.closure.get_or_init(|| {
            let mut closure = Reference::new();
            closure.insert_all(self.certificates.iter().cloned());
            closure.evaluate_with(self.reaches.clone());
            Box::new(closure)
        })
    }

    /// `audience`'s level over the subject in the positive graph.
    pub fn positive_power(&self, audience: Identifier) -> Option<Power> {
        self.level(audience)
    }

    /// `node`'s level in the subject's positive row.
    fn level(&self, node: Identifier) -> Option<Power> {
        self.row
            .binary_search_by_key(&node, |(n, _)| *n)
            .ok()
            .map(|at| self.row[at].1)
    }

    /// Whether `delegation`, about the subject, is live.
    ///
    /// Without revocations, it is live exactly when its issuer has standing
    /// over the subject.
    pub fn is_live(&self, delegation: &Digest<Delegation>) -> bool {
        if self.revocations {
            return self.evaluated().is_live(delegation);
        }
        self.delegation(delegation)
            .is_some_and(|v| self.level(v.issuer()).is_some())
    }

    /// The level `delegation`, about the subject, conveys.
    ///
    /// Without revocations, it conveys the lesser of its power and its
    /// issuer's.
    pub fn conveyed_power(&self, delegation: &Digest<Delegation>) -> Option<Power> {
        if self.revocations {
            return self.evaluated().conveyed_power(delegation);
        }
        let v = self.delegation(delegation)?;
        Some(self.level(v.issuer())?.min(v.payload().power))
    }

    /// The subject's closure, in [`CertificateId`] order.
    pub fn closure(&self) -> Vec<Certificate<W>> {
        self.certificates
            .iter()
            .map(|cert| match cert {
                VerifiedCertificate::Delegation(v) => {
                    Certificate::Delegation(Arc::clone(v.signed()))
                }
                VerifiedCertificate::Revocation(v) => {
                    Certificate::Revocation(Arc::clone(v.signed()))
                }
            })
            .collect()
    }
}

impl<W> fmt::Debug for View<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("View")
            .field("subject", &self.subject)
            .field("nodes", &self.row.len())
            .field("certificates", &self.certificates.len())
            .finish_non_exhaustive()
    }
}
