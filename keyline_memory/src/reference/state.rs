//! [`State`]: the certificate set and its synchronous evaluator.
//!
//! The evaluation program itself is `reference/eval.rs`, over array indexes.
//! This module is the shell around it. It interns each identifier a delegation
//! names as a _node_ and each delegation as an _edge_, keeps the graph as
//! certificates arrive, and turns answers back into identifiers.
//!
//! The first query after an insert evaluates both strata over the whole set,
//! and caches the result until the next insert that changes the set. Each
//! query then runs one search rooted at its subject. Any faster backend must
//! agree with it on every set; the conformance suite is how that is checked.
//!
//! Stratum 1 is global, so the first query after an insert costs what the
//! whole replica costs, not what the queried subject costs; later queries
//! share it. Without demand-driven evaluation, `effective_power` materializes
//! the subject's entire row before indexing into it, so a point query costs
//! what `members` costs. A search also sets aside space for every node in the
//! set. All of this suits an embedded replica holding one document's closure,
//! and not a relay.

use super::eval::{self, Edge, EdgeId, Entry, Evaluation, Graph, Level, Node, Revoked, Rows};
use crate::collections::Map;
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};
use core::fmt;
use keyhive_crypto::{digest::Digest, identifier::Identifier, verified::Verified};
use keyline::{
    certificate::{CertificateId, VerifiedCertificate},
    contract::{set_digest, CertificateSet, Version},
    delegation::Delegation,
    power::Power,
    revocation::{Revocation, RevocationId},
};
use once_cell::race::OnceBox;
use tracing::{debug, instrument};

/// A certificate set, with every [`Keyline`] query as a synchronous method.
///
/// Inserts take `&mut self` and queries `&self`; there is no async and no
/// lock. [`ReferenceKeyline`](crate::reference::ReferenceKeyline) adds the
/// concurrency. The conformance oracles and most tests want this form.
///
/// [`Keyline`]: keyline::contract::Keyline
pub struct State<W> {
    /// Every identifier a delegation names, as its node, which indexes `names`.
    nodes: Map<Identifier, Node>,
    names: Vec<Identifier>,

    /// Every delegation's edge, which indexes `delegations` and the graph.
    edges: Map<Digest<Delegation>, EdgeId>,

    /// Every delegation, verified, by edge: payload, signed form and digest,
    /// held once.
    delegations: Vec<Arc<Verified<Delegation>>>,

    /// The delegations between nodes: what evaluation reads.
    graph: Graph,

    /// Every revocation, verified, by digest.
    revocations: Map<Digest<RevocationId>, Arc<Verified<Revocation<W>>>>,

    /// Target delegation -> the revocations naming it: an index over
    /// `revocations`.
    revocations_of: Map<Digest<Delegation>, Vec<Arc<Verified<Revocation<W>>>>>,

    /// Counts the inserts that changed the set.
    version: Version,

    /// Strata 1 and 2 for the set as it stands: filled by the first query
    /// after an insert, emptied by the next insert that changes the set.
    /// `OnceBox` is `Sync`, so queries behind a read lock share it.
    evaluation: OnceBox<Evaluation>,
}

impl<W> State<W> {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many certificates are in the set.
    pub fn len(&self) -> usize {
        self.delegations.len() + self.revocations.len()
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool {
        self.delegations.is_empty() && self.revocations.is_empty()
    }

    /// The version of the set: [`Version::INITIAL`] when empty, and one more
    /// for every insert that added a certificate.
    pub fn version(&self) -> Version {
        self.version
    }

    /// Add a batch of certificates. Returns the version after.
    ///
    /// The version moves, and the cached evaluation is dropped, only if the
    /// batch added a certificate, so duplicate gossip costs nothing.
    pub fn insert_all<I: IntoIterator<Item = VerifiedCertificate<W>>>(
        &mut self,
        batch: I,
    ) -> Version {
        let added = batch
            .into_iter()
            .fold(false, |added, cert| self.add(cert) || added);
        if added {
            self.version = self.version.next();
            self.evaluation = OnceBox::new();
        }
        self.version
    }

    /// Add one certificate. Returns whether it was new.
    pub fn insert(&mut self, cert: VerifiedCertificate<W>) -> bool {
        let before = self.version;
        self.insert_all([cert]) != before
    }

    /// Whether a certificate with this identity is in the set.
    pub fn contains(&self, cert: &CertificateId) -> bool {
        match cert {
            CertificateId::Delegation(h) => self.edges.contains_key(h),
            CertificateId::Revocation(k) => self.revocations.contains_key(k),
        }
    }

    /// A new [`State`] containing the certificates specified in `certs`, taken
    /// from `self`'s set. IDs not in that set are skipped.
    pub fn subset<'a, I: IntoIterator<Item = &'a CertificateId>>(&self, certs: I) -> Self {
        let mut subset = Self::new();
        subset.insert_all(certs.into_iter().filter_map(|cert| self.get(cert)));
        subset
    }

    /// The certificate as verified, if present. Shares it.
    pub fn get(&self, cert: &CertificateId) -> Option<VerifiedCertificate<W>> {
        match cert {
            CertificateId::Delegation(h) => self
                .edges
                .get(h)
                .map(|h| VerifiedCertificate::Delegation(Arc::clone(&self.delegations[h.0]))),
            CertificateId::Revocation(k) => self
                .revocations
                .get(k)
                .map(|v| VerifiedCertificate::Revocation(Arc::clone(v))),
        }
    }

    /// Every certificate, in [`CertificateId`] order.
    pub fn certificates(&self) -> Vec<VerifiedCertificate<W>> {
        self.in_order(self.ids().collect())
    }

    /// The delegation with this digest, if present.
    pub fn delegation(&self, cert: &Digest<Delegation>) -> Option<&Verified<Delegation>> {
        self.edges.get(cert).map(|h| self.delegations[h.0].as_ref())
    }

    /// The revocation with this digest, if present.
    pub fn revocation(&self, cert: &Digest<RevocationId>) -> Option<&Verified<Revocation<W>>> {
        self.revocations.get(cert).map(Arc::as_ref)
    }

    /// Revocations naming this delegation, covering or not.
    pub fn revocations_of(
        &self,
        delegation: &Digest<Delegation>,
    ) -> BTreeSet<Digest<RevocationId>> {
        self.revocations_of
            .get(delegation)
            .into_iter()
            .flatten()
            .map(|r| r.digest().coerce())
            .collect()
    }

    /// Every delegation from `subject` to `audience`, live or not, each with its
    /// issuer.
    pub fn delegations_to(
        &self,
        subject: Identifier,
        audience: Identifier,
    ) -> BTreeMap<Digest<Delegation>, (Identifier, Delegation)> {
        self.about(&subject)
            .map(|h| &self.delegations[h.0])
            .filter(|v| v.payload().audience == audience)
            .map(|v| (v.digest(), (v.issuer(), *v.payload())))
            .collect()
    }

    /// `audience`'s live level over `subject`.
    #[instrument(level = "trace", skip(self), fields(%subject, %audience))]
    pub fn effective_power(&self, subject: Identifier, audience: Identifier) -> Option<Power> {
        if subject == audience {
            return Some(Power::Admin);
        }
        power(eval::level_in(
            &self.live_row(subject),
            self.node(&audience)?,
        ))
    }

    /// Every node but `subject` with a live route to it, with its level.
    #[instrument(level = "trace", skip(self), fields(%subject))]
    pub fn members(&self, subject: Identifier) -> BTreeMap<Identifier, Power> {
        self.live_row(subject)
            .iter()
            .filter_map(|e| Some((self.names[e.node.0], power(e.level)?)))
            .filter(|(id, _)| *id != subject)
            .collect()
    }

    /// The subject of every delegation in the set.
    pub fn subjects(&self) -> BTreeSet<Identifier> {
        eval::subjects(&self.graph)
            .into_iter()
            .map(|s| self.names[s.0])
            .collect()
    }

    /// Whether `delegation` is live.
    #[instrument(level = "trace", skip(self), fields(%delegation))]
    pub fn is_live(&self, delegation: &Digest<Delegation>) -> bool {
        self.edges
            .get(delegation)
            .is_some_and(|h| self.evaluation().caps[h.0] != eval::NONE)
    }

    /// The level `delegation` conveys, which is its cap. Returns `None` if it
    /// is not live. Evaluation leaves an uncovered edge's cap at its power, so
    /// its issuer's effective power clamps it here.
    #[instrument(level = "trace", skip(self), fields(%delegation))]
    pub fn conveyed_power(&self, delegation: &Digest<Delegation>) -> Option<Power> {
        let h = *self.edges.get(delegation)?;
        let Evaluation { covered, caps, .. } = self.evaluation();
        let cap = power(caps[h.0])?;
        if covered[h.0] {
            return Some(cap);
        }
        let v = &self.delegations[h.0];
        Some(
            self.effective_power(v.payload().subject, v.issuer())?
                .min(cap),
        )
    }

    /// `audience`'s level over `subject` in the positive graph.
    #[instrument(level = "trace", skip(self), fields(%subject, %audience))]
    pub fn positive_power(&self, subject: Identifier, audience: Identifier) -> Option<Power> {
        if subject == audience {
            return Some(Power::Admin);
        }
        let row = &self.evaluation().reaches[self.node(&subject)?.0];
        power(eval::level_in(row, self.node(&audience)?))
    }

    /// The closure of `subject`, in [`CertificateId`] order.
    #[instrument(level = "trace", skip(self), fields(%subject))]
    pub fn closure(&self, subject: Identifier) -> Vec<VerifiedCertificate<W>> {
        let Some(subject) = self.node(&subject) else {
            return Vec::new();
        };
        let row = &self.evaluation().reaches[subject.0];
        self.in_order(self.certificates_about(row.iter().map(|e| &self.names[e.node.0])))
    }

    /// The rows in the positive graph of `subject` and of every subject it
    /// reaches: each node with standing over the row's subject, the subject
    /// itself at `Admin`. Leaves the cached evaluation alone.
    pub(crate) fn positive_rows(
        &self,
        subject: Identifier,
    ) -> Map<Identifier, Map<Identifier, Power>> {
        let Some(root) = self.node(&subject) else {
            return [(subject, [(subject, Power::Admin)].into_iter().collect())]
                .into_iter()
                .collect();
        };
        eval::positive(&self.graph, &[root])
            .iter()
            .enumerate()
            .filter(|(_, row)| !row.is_empty())
            .map(|(s, row)| {
                let row = row
                    .iter()
                    .filter_map(|e| Some((self.names[e.node.0], power(e.level)?)))
                    .collect();
                (self.names[s], row)
            })
            .collect()
    }

    /// Every delegation in the set.
    pub(crate) fn delegations(&self) -> impl Iterator<Item = &Verified<Delegation>> + '_ {
        self.delegations.iter().map(Arc::as_ref)
    }

    /// Every revocation whose target is in the set, as the target's subject
    /// and the revocation's issuer.
    pub(crate) fn revokers(&self) -> impl Iterator<Item = (Identifier, Identifier)> + '_ {
        self.revocations_of
            .iter()
            .flat_map(move |(h, revocations)| {
                self.delegation(h).into_iter().flat_map(move |d| {
                    revocations
                        .iter()
                        .map(move |r| (d.payload().subject, r.issuer()))
                })
            })
    }

    /// The issuers of the revocations naming `delegation`.
    pub(crate) fn revokers_of(
        &self,
        delegation: &Digest<Delegation>,
    ) -> impl Iterator<Item = Identifier> + '_ {
        self.revocations_of
            .get(delegation)
            .into_iter()
            .flatten()
            .map(|r| r.issuer())
    }

    /// Evaluate the set now, taking `reaches` as stratum 1: it must hold the
    /// positive row of every subject in the set, as [`Self::positive_rows`]
    /// gives them. Does nothing if the set is already evaluated.
    pub(crate) fn evaluate_with(&self, reaches: &Map<Identifier, Map<Identifier, Power>>) {
        let node = |id| self.node(id).expect("a row names only nodes of the set");
        let mut rows: Rows = Vec::new();
        rows.resize_with(self.names.len(), Vec::new);
        for (s, found) in reaches {
            let row = &mut rows[node(s).0];
            row.extend(found.iter().map(|(n, l)| Entry {
                node: node(n),
                level: level(*l),
            }));
            row.sort_unstable_by_key(|e| e.node);
        }
        let _ = self.evaluation.set(Box::new(self.evaluate_from(rows)));
    }

    /// The delegations about `nodes` and the revocations naming them,
    /// unsorted: a closure's certificates, given its nodes.
    pub(crate) fn certificates_about<'a, I: IntoIterator<Item = &'a Identifier>>(
        &self,
        nodes: I,
    ) -> Vec<CertificateId> {
        nodes
            .into_iter()
            .flat_map(|n| self.about(n))
            .flat_map(|h| {
                let digest = self.delegations[h.0].digest();
                core::iter::once(CertificateId::from(digest)).chain(
                    self.revocations_of
                        .get(&digest)
                        .into_iter()
                        .flatten()
                        .map(|r| CertificateId::Revocation(r.digest().coerce())),
                )
            })
            .collect()
    }

    /// A digest of the whole set.
    pub fn digest(&self) -> Digest<CertificateSet> {
        set_digest(self.ids())
    }

    /// Every certificate's identity, in no particular order.
    fn ids(&self) -> impl Iterator<Item = CertificateId> + '_ {
        self.edges
            .keys()
            .map(|h| CertificateId::Delegation(*h))
            .chain(
                self.revocations
                    .keys()
                    .map(|k| CertificateId::Revocation(*k)),
            )
    }

    /// The certificates with these identities, sorted and deduplicated.
    fn in_order(&self, mut ids: Vec<CertificateId>) -> Vec<VerifiedCertificate<W>> {
        ids.sort_unstable();
        ids.dedup();
        ids.iter().filter_map(|id| self.get(id)).collect()
    }

    /// Add one certificate without moving the version.
    #[instrument(level = "debug", skip(self, cert), fields(id = ?cert.id()))]
    fn add(&mut self, cert: VerifiedCertificate<W>) -> bool {
        if self.contains(&cert.id()) {
            debug!("duplicate certificate; not inserted");
            return false;
        }

        match cert {
            VerifiedCertificate::Delegation(v) => {
                let d = v.payload();
                debug!(
                    issuer = %v.issuer(),
                    audience = %d.audience,
                    subject = %d.subject,
                    power = %d.power,
                    citation = d.citation.is_some(),
                    "delegation inserted"
                );
                let edge = Edge {
                    issuer: self.intern(v.issuer()),
                    audience: self.intern(d.audience),
                    subject: self.intern(d.subject),
                    power: level(d.power),
                };
                let h = EdgeId(self.delegations.len());
                let at =
                    eval::first_from(&self.graph, &self.graph.about[edge.subject.0], edge.issuer);
                self.graph.about[edge.subject.0].insert(at, h);
                self.graph.edges.push(edge);
                self.edges.insert(v.digest(), h);
                self.delegations.push(v);
            }
            VerifiedCertificate::Revocation(v) => {
                let r = v.payload();
                debug!(
                    issuer = %v.issuer(),
                    revoke = %r.revoke,
                    target_known = self.edges.contains_key(&r.revoke),
                    "revocation inserted"
                );
                self.revocations_of
                    .entry(r.revoke)
                    .or_default()
                    .push(Arc::clone(&v));
                self.revocations.insert(v.digest().coerce(), v);
            }
        }
        true
    }

    /// The cached evaluation, computed on first use after a change.
    fn evaluation(&self) -> &Evaluation {
        self.evaluation.get_or_init(|| Box::new(self.evaluate()))
    }

    /// Run both strata. Pure in the set.
    #[instrument(level = "debug", skip(self), fields(
        delegations = self.delegations.len(),
        revocations = self.revocations.len(),
    ))]
    fn evaluate(&self) -> Evaluation {
        self.evaluate_from(eval::positive(&self.graph, &eval::subjects(&self.graph)))
    }

    /// Run stratum 2 over stratum 1's `reaches`.
    fn evaluate_from(&self, reaches: Rows) -> Evaluation {
        let evaluation = eval::evaluate(&self.graph, &self.revoked(), reaches);
        debug!(
            covered = evaluation.covered.iter().filter(|c| **c).count(),
            dead = evaluation.caps.iter().filter(|c| **c == eval::NONE).count(),
            "evaluated"
        );
        evaluation
    }

    /// Every revoked delegation in the set with the nodes that revoked it.
    ///
    /// A key that no delegation names is on no route, so its revocations cover
    /// nothing and are left out. The exclusion set depends only on who revoked
    /// a delegation and, for an Admin one, on its subject, so sorting by those
    /// puts delegations that share a set, and so a search, side by side.
    fn revoked(&self) -> Vec<Revoked> {
        let mut revoked: Vec<Revoked> = self
            .revocations_of
            .iter()
            .filter_map(|(h, revocations)| {
                let edge = *self.edges.get(h)?;
                let mut revokers: Vec<Node> = revocations
                    .iter()
                    .filter_map(|r| self.node(&r.issuer()))
                    .collect();
                revokers.sort_unstable();
                revokers.dedup();
                (!revokers.is_empty()).then_some(Revoked { edge, revokers })
            })
            .collect();
        revoked.sort_unstable_by(|a, b| {
            let spared = |r: &Revoked| {
                let edge = &self.graph.edges[r.edge.0];
                (edge.power == eval::ADMIN).then_some(edge.subject)
            };
            (&a.revokers, spared(a), a.edge).cmp(&(&b.revokers, spared(b), b.edge))
        });
        revoked
    }

    /// `subject`'s live row: every node with standing over it, itself included.
    fn live_row(&self, subject: Identifier) -> Vec<Entry> {
        self.node(&subject).map_or_else(Vec::new, |s| {
            eval::live_rows(&self.graph, self.evaluation(), s).swap_remove(s.0)
        })
    }

    /// The edges about `subject`.
    fn about(&self, subject: &Identifier) -> impl Iterator<Item = EdgeId> + '_ {
        self.node(subject)
            .into_iter()
            .flat_map(|s| self.graph.about[s.0].iter().copied())
    }

    fn node(&self, id: &Identifier) -> Option<Node> {
        self.nodes.get(id).copied()
    }

    /// The node for `id`, made now if no delegation named it yet.
    fn intern(&mut self, id: Identifier) -> Node {
        *self.nodes.entry(id).or_insert_with(|| {
            self.names.push(id);
            self.graph.about.push(Vec::new());
            Node(self.names.len() - 1)
        })
    }
}

// Manual: derives would bound `W`, which no field needs (every certificate is
// shared, so a clone copies pointers), and a clone should not carry the cache.
impl<W> Default for State<W> {
    fn default() -> Self {
        State {
            nodes: Map::new(),
            names: Vec::new(),
            edges: Map::new(),
            delegations: Vec::new(),
            graph: Graph {
                edges: Vec::new(),
                about: Vec::new(),
            },
            revocations: Map::new(),
            revocations_of: Map::new(),
            version: Version::INITIAL,
            evaluation: OnceBox::new(),
        }
    }
}

impl<W> Clone for State<W> {
    fn clone(&self) -> Self {
        State {
            nodes: self.nodes.clone(),
            names: self.names.clone(),
            edges: self.edges.clone(),
            delegations: self.delegations.clone(),
            graph: self.graph.clone(),
            revocations: self.revocations.clone(),
            revocations_of: self.revocations_of.clone(),
            version: self.version,
            evaluation: OnceBox::new(),
        }
    }
}

impl<W> fmt::Debug for State<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("certificates", &self.len())
            .field("version", &self.version)
            .field("evaluated", &self.evaluation.get().is_some())
            .finish_non_exhaustive()
    }
}

/// A power as the byte evaluation computes with.
fn level(power: Power) -> Level {
    match power {
        Power::Relay => eval::RELAY,
        Power::Read => 2,
        Power::Edit => 3,
        Power::Admin => eval::ADMIN,
    }
}

/// The power a level stands for; `None` for no standing.
fn power(level: Level) -> Option<Power> {
    Power::ALL
        .into_iter()
        .find(|power| self::level(*power) == level)
}
