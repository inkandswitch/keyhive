//! The positive graph with each identifier interned as a [`Node`], and the
//! positive rows composed over it.
//!
//! A row is composed by one widest-path pass, and the pass runs once per row
//! for every subject a sweep touches. Over interned nodes it does no hashing:
//! the delegations about a subject are an array sorted by issuer, cached rows
//! are indexed by node, and a scratch array stamped per pass marks the nodes
//! the pass has settled. An [`Identifier`] is hashed only where a caller
//! names one.

use crate::collections::{Map, Set};
use alloc::{sync::Arc, vec::Vec};
use keyhive_crypto::identifier::Identifier;
use keyline::power::Power;

/// Every delegation as an edge between interned nodes, and the positive rows
/// composed over them.
#[derive(Debug, Clone, Default)]
pub(super) struct Graph {
    index: Map<Identifier, Node>,
    names: Vec<Identifier>,

    /// Per node, the delegations about it, sorted by issuer, so a pass finds
    /// a settled node's edges by binary search.
    about: Vec<Vec<Edge>>,

    /// Per node, its row, if made since the last delegation about a node in
    /// it. A row is final, so a pass reads it instead of searching again.
    rows: Vec<Option<Arc<Row>>>,

    /// Per node, the subjects whose row holds it: which rows a delegation
    /// about the node drops.
    dependents: Vec<Set<Node>>,

    scratch: Scratch,
}

impl Graph {
    /// The node for `id`, interned now if no delegation named it yet.
    pub(super) fn intern(&mut self, id: Identifier) -> Node {
        if let Some(node) = self.index.get(&id) {
            return *node;
        }
        let node = Node(u32::try_from(self.names.len()).expect("fewer than 2³² identifiers"));
        self.index.insert(id, node);
        self.names.push(id);
        self.about.push(Vec::new());
        self.rows.push(None);
        self.dependents.push(Set::default());
        node
    }

    /// The node for `id`, if one is interned.
    pub(super) fn node(&self, id: &Identifier) -> Option<Node> {
        self.index.get(id).copied()
    }

    /// The identifier `node` interns.
    pub(super) fn name(&self, node: Node) -> Identifier {
        self.names[node.index()]
    }

    /// Whether some delegation is about `node`.
    pub(super) fn is_subject(&self, node: Node) -> bool {
        !self.about[node.index()].is_empty()
    }

    /// Record a delegation. Returns its subject's node; the caller drops the
    /// rows that hold it with [`Graph::invalidate`].
    pub(super) fn add_delegation(
        &mut self,
        subject: Identifier,
        issuer: Identifier,
        audience: Identifier,
        power: Power,
    ) -> Node {
        let edge = Edge {
            issuer: self.intern(issuer),
            audience: self.intern(audience),
            power,
        };
        let subject = self.intern(subject);
        let about = &mut self.about[subject.index()];
        let at = about.partition_point(|e| e.issuer <= edge.issuer);
        about.insert(at, edge);
        subject
    }

    /// `subject`'s cached row, if it has one.
    pub(super) fn cached_row(&self, subject: Node) -> Option<Arc<Row>> {
        self.rows[subject.index()].clone()
    }

    /// `subject`'s row, composed in one pass from the rows of the subjects
    /// it reaches, which are made first by the same means. `None` if those
    /// subjects reach each other in a cycle, or nest deeper than
    /// [`MAX_DEPTH`]: the caller searches for the row instead. Rows finished
    /// before giving up stay cached: each is final.
    pub(super) fn row(&mut self, subject: Node) -> Option<Arc<Row>> {
        self.compose(subject, &mut Vec::new())
    }

    fn compose(&mut self, subject: Node, path: &mut Vec<Node>) -> Option<Arc<Row>> {
        if let Some(row) = self.cached_row(subject) {
            return Some(row);
        }
        if path.len() >= MAX_DEPTH || path.contains(&subject) {
            return None;
        }
        path.push(subject);
        // Each round makes at least one missing row, so the loop ends.
        let row = loop {
            let (row, missing) = self.widest(subject);
            if missing.is_empty() {
                break row;
            }
            for m in missing {
                self.compose(m, path)?;
            }
        };
        path.pop();
        Some(self.cache_row(subject, row))
    }

    /// One widest-path pass from `root`: along the delegations about
    /// `root`, and into the cached row of every subject it reaches. Returns
    /// the row, sorted by node, and the subjects reached whose rows are not
    /// cached, which the row is missing.
    ///
    /// A step never raises a level, so a node's first pop from the highest
    /// bucket settles it, as in the reference's search.
    fn widest(&mut self, root: Node) -> (Vec<(Node, Power)>, Vec<Node>) {
        let Graph {
            about,
            rows,
            scratch,
            ..
        } = self;
        let stamp = scratch.next_pass(about.len());
        let mut row = Vec::new();
        let mut missing = Vec::new();
        scratch.buckets[Power::Admin.rank()].push((root, Power::Admin));

        while let Some((u, lu)) = scratch.buckets.iter_mut().rev().find_map(Vec::pop) {
            if scratch.settled[u.index()] == stamp {
                continue;
            }
            scratch.settled[u.index()] = stamp;
            row.push((u, lu));

            let edges = &about[root.index()];
            let from = edges.partition_point(|e| e.issuer < u);
            for e in edges[from..].iter().take_while(|e| e.issuer == u) {
                let level = lu.min(e.power);
                scratch.buckets[level.rank()].push((e.audience, level));
            }

            if u != root && !about[u.index()].is_empty() {
                match &rows[u.index()] {
                    Some(members) => {
                        for (x, lx) in members.iter() {
                            let level = lu.min(*lx);
                            scratch.buckets[level.rank()].push((*x, level));
                        }
                    }
                    None => missing.push(u),
                }
            }
        }
        row.sort_unstable_by_key(|(n, _)| *n);
        (row, missing)
    }

    /// Cache `subject`'s row, and record each of its nodes as one a
    /// delegation about drops it.
    pub(super) fn cache_row(&mut self, subject: Node, row: Vec<(Node, Power)>) -> Arc<Row> {
        for (node, _) in &row {
            self.dependents[node.index()].insert(subject);
        }
        let row: Arc<Row> = row.into();
        self.rows[subject.index()] = Some(Arc::clone(&row));
        row
    }

    /// The subjects whose rows hold `node`.
    pub(super) fn dependents(&self, node: Node) -> impl Iterator<Item = Node> + '_ {
        self.dependents[node.index()].iter().copied()
    }

    /// Drop every row that holds `node`. Returns the subjects whose rows
    /// were dropped.
    pub(super) fn invalidate(&mut self, node: Node) -> Vec<Node> {
        let subjects: Vec<Node> = core::mem::take(&mut self.dependents[node.index()])
            .into_iter()
            .collect();
        for subject in &subjects {
            if let Some(row) = self.rows[subject.index()].take() {
                for (n, _) in row.iter().filter(|(n, _)| *n != node) {
                    self.dependents[n.index()].remove(subject);
                }
            }
        }
        subjects
    }
}

/// An interned [`Identifier`]: an index into the [`Graph`]'s tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Node(u32);

impl Node {
    fn index(self) -> usize {
        self.0 as usize
    }
}

/// A subject's positive row: each node with standing over it, at its level,
/// sorted by node.
pub(super) type Row = [(Node, Power)];

/// A delegation about some subject, between interned nodes.
#[derive(Debug, Clone, Copy)]
struct Edge {
    issuer: Node,
    audience: Node,
    power: Power,
}

/// Space a pass reuses: buckets of queued steps, and a stamp per node that
/// marks the nodes the current pass has settled.
#[derive(Debug, Clone, Default)]
struct Scratch {
    buckets: [Vec<(Node, Power)>; Power::ALL.len()],
    settled: Vec<u32>,
    stamp: u32,
}

impl Scratch {
    /// Start a pass over `nodes` nodes. Returns its stamp.
    fn next_pass(&mut self, nodes: usize) -> u32 {
        self.settled.resize(nodes, 0);
        self.stamp = self.stamp.wrapping_add(1);
        if self.stamp == 0 {
            // A wrapped stamp could match a stale one: clear them all.
            self.settled.fill(0);
            self.stamp = 1;
        }
        self.stamp
    }
}

/// `level` of `node` in `row`, if it is there.
pub(super) fn level(row: &Row, node: Node) -> Option<Power> {
    row.binary_search_by_key(&node, |(n, _)| *n)
        .ok()
        .map(|at| row[at].1)
}

/// How deeply [`Graph::row`] nests subjects before handing a row to the
/// reference's search, which needs no stack.
const MAX_DEPTH: usize = 32;
