//! The evaluation program in `design/keyline/implementation.md`, over array
//! indexes.
//!
//! A [`Node`] is an identifier and an [`EdgeId`] a delegation, each named by its
//! index. `State` interns them and calls [`evaluate`] for both strata and
//! [`live_rows`] for each query. Nothing here knows about certificates,
//! digests or caches.
//!
//! ```text
//! stratum 1   reaches   = search(all subjects, exclude ∅, cap = power)
//!             admin_reach(k) = { n : k reaches n at Admin } ∪ {k}
//!             covered(h) = ⋃ admin_reach(k) for every k revoking h, less
//!                          subject(h) when h is Admin and k neither issued
//!                          nor received it
//!
//! stratum 2   live      = least fixed point:  h joins when issuer(h) is reachable
//!                         from subject(h) over live edges avoiding covered(h),
//!                         and audience(h) has not revoked h itself
//!             cap       = least fixed point from Relay: covered h conveys at most
//!                         the level issuer(h) holds on a derivation avoiding covered(h)
//!
//! query       search(s, exclude ∅, cap)
//! ```
//!
//! [`search`] is one procedure: a widest-path pass per root, iterated to a
//! fixed point across every root it discovers.
//!
//! # Shortcuts
//!
//! Five shortcuts depart from a literal transcription and preserve every
//! answer (the conformance oracles transcribe the program literally, so
//! agreement checks this):
//!
//! - _Coverage that touches no route is dropped._ A revoked delegation whose
//!   covered nodes all lack standing over its subject needs no context.
//! - _Contexts are shared._ Delegations with the same exclusion set share one
//!   search per round.
//! - _One unexcluded search pre-filters._ Reach avoiding a set is a subset of
//!   reach avoiding nothing, so a delegation unreached there is skipped.
//! - _Uncovered edges are usable from the first round._ A search steps along
//!   an edge only from a node it has already reached, so every edge it uses
//!   is grounded. Allowing every uncovered edge at once therefore finds
//!   exactly the uncovered edges the least fixed point would, in one round
//!   instead of one round per link of the longest chain. Only covered edges
//!   need the fixed point.
//! - _Uncovered caps are `power`._ An uncovered edge's cap would be
//!   `min(power, issuer's plain level)`. Every search, final or in a context,
//!   reaches the issuer at or below that level, so `power` alone gives the
//!   same `min`.
//!
//! # Verification
//!
//! This file keeps to the Rust that Aeneas translates into Lean, so that it
//! can be proven equal to the model in `formal/lean`: vectors, slices,
//! indexing and `while` loops, with no iterators, closures or maps, and
//! nothing from outside `alloc`.

use alloc::{vec, vec::Vec};

/// No standing, or a level from `Relay` (1) to [`ADMIN`] (4).
pub type Level = u8;

/// No standing.
pub const NONE: Level = 0;

/// `Relay`, the lowest level a live delegation conveys.
pub const RELAY: Level = 1;

/// `Admin`, the top level.
pub const ADMIN: Level = 4;

/// An identifier, as its index in every per-node array.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Node(pub usize);

/// A delegation, as its index in every per-edge array.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EdgeId(pub usize);

/// A delegation between nodes.
#[derive(Clone)]
pub struct Edge {
    pub issuer: Node,
    pub audience: Node,
    pub subject: Node,
    pub power: Level,
}

/// Every delegation in the set.
///
/// Well-formed when every node an edge names is below `about.len()`, and
/// `about[s]` lists exactly the edges about `s`, sorted by issuer.
#[derive(Clone)]
pub struct Graph {
    /// The delegations, by [`EdgeId`].
    pub edges: Vec<Edge>,

    /// Per node, the edges about it, sorted by issuer.
    pub about: Vec<Vec<EdgeId>>,
}

/// A revoked delegation, and the issuers of the revocations naming it.
pub struct Revoked {
    pub edge: EdgeId,
    pub revokers: Vec<Node>,
}

/// One node's level in a row.
pub struct Entry {
    pub node: Node,
    pub level: Level,
}

/// Per subject, the nodes with standing over it, sorted by node. A subject
/// that was not searched has an empty row.
pub type Rows = Vec<Vec<Entry>>;

/// Covered edges sharing one exclusion set, and therefore one search.
pub struct Context {
    /// Per node, whether the set holds it.
    pub excluded: Vec<bool>,
    pub edges: Vec<EdgeId>,
}

/// Stratum 1's verdict on the revocations.
pub struct Coverage {
    /// Per edge, whether some node on its routes is covered.
    pub covered: Vec<bool>,

    /// The covered edges that could still be live.
    pub contexts: Vec<Context>,
}

/// Both strata, for one set.
pub struct Evaluation {
    /// Stratum 1: every subject's row in the positive graph.
    pub reaches: Rows,

    /// Per edge, whether it is covered.
    pub covered: Vec<bool>,

    /// Stratum 2: per edge, the most it conveys in a search, or [`NONE`] if it
    /// is dead. For a live uncovered edge this is its power, which its
    /// issuer's level then clamps.
    pub caps: Vec<Level>,
}

/// Run stratum 2 over stratum 1's `reaches`, which must be [`positive`]'s
/// answer. Edges of `revoked` that share an exclusion set share a search if
/// they are adjacent; the order changes no answer.
pub fn evaluate(g: &Graph, revoked: &[Revoked], reaches: Rows) -> Evaluation {
    let Coverage { covered, contexts } = coverage(g, revoked, &reaches);
    let live = live_set(g, &contexts, &covered);
    let caps = live_caps(g, &contexts, live);
    Evaluation {
        reaches,
        covered,
        caps,
    }
}

/// Stratum 1: the positive rows of `roots` and of every subject they reach,
/// blind to revocations.
pub fn positive(g: &Graph, roots: &[Node]) -> Rows {
    let excluded = vec![false; g.about.len()];
    let caps = powers(g);
    search(g, roots, &excluded, &caps)
}

/// The live rows of `subject` and of every subject it reaches.
pub fn live_rows(g: &Graph, evaluation: &Evaluation, subject: Node) -> Rows {
    let excluded = vec![false; g.about.len()];
    let roots = vec![subject; 1];
    search(g, &roots, &excluded, &evaluation.caps)
}

/// Every node some edge is about.
pub fn subjects(g: &Graph) -> Vec<Node> {
    let mut out = Vec::new();
    let mut s = 0;
    while s < g.about.len() {
        if !g.about[s].is_empty() {
            out.push(Node(s));
        }
        s += 1;
    }
    out
}

/// `node`'s level in a row, or [`NONE`].
pub fn level_in(row: &[Entry], node: Node) -> Level {
    let mut lo = 0;
    let mut hi = row.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if row[mid].node.0 < node.0 {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo < row.len() && row[lo].node == node {
        row[lo].level
    } else {
        NONE
    }
}

/// Stratum 1: which revoked edges are covered, grouped by exclusion set.
fn coverage(g: &Graph, revoked: &[Revoked], reaches: &[Vec<Entry>]) -> Coverage {
    let admin = admin_reach(reaches);
    let mut coverage = Coverage {
        covered: vec![false; g.edges.len()],
        contexts: Vec::new(),
    };
    let mut i = 0;
    while i < revoked.len() {
        let edge = &g.edges[revoked[i].edge.0];
        let excluded = exclusion(edge, &revoked[i].revokers, &admin);
        cover(
            edge,
            &revoked[i],
            &reaches[edge.subject.0],
            excluded,
            &mut coverage,
        );
        i += 1;
    }
    coverage
}

/// Record a revoked edge as covered, and add it to a context if it could be
/// live.
///
/// A route for `h` transits only nodes with standing over `subject(h)`, which
/// are the nodes of `row`, so if no covered node has that standing, `h` behaves
/// exactly as an uncovered edge and is dropped: a revocation by a key with no
/// standing over `h`'s subject costs no context. The set itself is kept whole,
/// not trimmed to those nodes, so that it depends only on who revoked `h` and,
/// for an Admin `h`, on its subject. Excluding a node without standing over a
/// search's root changes nothing, since the search never reaches it.
///
/// The audience is not on the route to the issuer, so this is the one place a
/// revocation's effect is decided by the signer's identity rather than their
/// admin reach.
fn cover(
    edge: &Edge,
    revoked: &Revoked,
    row: &[Entry],
    excluded: Vec<bool>,
    coverage: &mut Coverage,
) {
    if !touches(row, &excluded) {
        return;
    }
    coverage.covered[revoked.edge.0] = true;
    if contains(&revoked.revokers, edge.audience) || excludes_an_endpoint(edge, &excluded) {
        return;
    }
    let n = coverage.contexts.len();
    if n > 0 && same_exclusion(&coverage.contexts[n - 1].excluded, &excluded) {
        coverage.contexts[n - 1].edges.push(revoked.edge);
    } else {
        coverage.contexts.push(Context {
            excluded,
            edges: vec![revoked.edge; 1],
        });
    }
}

/// Per node, the subjects it reaches at Admin, however derived.
fn admin_reach(reaches: &[Vec<Entry>]) -> Vec<Vec<Node>> {
    let mut admin = no_lists(reaches.len());
    let mut s = 0;
    while s < reaches.len() {
        let mut i = 0;
        while i < reaches[s].len() {
            if reaches[s][i].level == ADMIN {
                let k = reaches[s][i].node;
                admin[k.0].push(Node(s));
            }
            i += 1;
        }
        s += 1;
    }
    admin
}

/// `covered(h, ·)`: each revoker's admin reach and the revoker itself. A third
/// party's revocation of an Admin delegation spares the delegation's own
/// subject.
fn exclusion(edge: &Edge, revokers: &[Node], admin: &[Vec<Node>]) -> Vec<bool> {
    let mut excluded = vec![false; admin.len()];
    let mut i = 0;
    while i < revokers.len() {
        let k = revokers[i];
        let exempt = edge.power == ADMIN && k != edge.issuer && k != edge.audience;
        if !(exempt && k == edge.subject) {
            excluded[k.0] = true;
        }
        let mut j = 0;
        while j < admin[k.0].len() {
            let n = admin[k.0][j];
            if !(exempt && n == edge.subject) {
                excluded[n.0] = true;
            }
            j += 1;
        }
        i += 1;
    }
    excluded
}

/// Whether any node in `row` is excluded.
fn touches(row: &[Entry], excluded: &[bool]) -> bool {
    let mut i = 0;
    while i < row.len() {
        if excluded[row[i].node.0] {
            return true;
        }
        i += 1;
    }
    false
}

fn contains(nodes: &[Node], node: Node) -> bool {
    let mut i = 0;
    while i < nodes.len() {
        if nodes[i] == node {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether the edge's issuer or subject is excluded.
///
/// A shortcut only: the context search excludes these nodes anyway (an
/// excluded subject reaches nothing, an excluded issuer is never reached), so
/// the edge could not be found live there. Skipping it saves a search root.
/// Because the answer cannot change, mutation testing skips this function
/// (`.cargo/mutants.toml`).
fn excludes_an_endpoint(edge: &Edge, excluded: &[bool]) -> bool {
    excluded[edge.issuer.0] || excluded[edge.subject.0]
}

/// Whether two exclusion sets are equal. Answering `false` for equal sets
/// would only cost a search.
fn same_exclusion(a: &[bool], b: &[bool]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Stratum 2, existence: the least fixed point of the live set, as each live
/// edge's power, and [`NONE`] for a dead one.
///
/// Every uncovered edge is usable from the first round, so the rounds are only
/// for covered edges. Each round re-runs the search over the usable edges,
/// adds the covered edges found live in their contexts, and stops when it adds
/// none. It terminates because the usable edges only grow.
fn live_set(g: &Graph, contexts: &[Context], covered: &[bool]) -> Vec<Level> {
    let excluded = vec![false; g.about.len()];
    let roots = subjects(g);
    let mut usable = uncovered(g, covered);
    loop {
        // One shared pass with no exclusion serves every uncovered edge and
        // prunes covered ones: reach avoiding a set is a subset of reach
        // avoiding nothing.
        let base = search(g, &roots, &excluded, &usable);
        let mut found = Vec::new();
        let mut c = 0;
        while c < contexts.len() {
            find_live(g, &contexts[c], &usable, &base, &mut found);
            c += 1;
        }
        if found.is_empty() {
            // No audience check for uncovered edges: a delegation its audience
            // revoked is always covered (the audience is in its own reach and
            // has standing over the subject whenever the delegation could be
            // live).
            return grounded(g, &usable, &base);
        }
        let mut i = 0;
        while i < found.len() {
            usable[found[i].0] = g.edges[found[i].0].power;
            i += 1;
        }
    }
}

/// The edges of `ctx`, not yet usable, whose issuer is reached avoiding its
/// exclusion set.
fn find_live(
    g: &Graph,
    ctx: &Context,
    usable: &[Level],
    base: &[Vec<Entry>],
    found: &mut Vec<EdgeId>,
) {
    let mut candidates = Vec::new();
    let mut roots = Vec::new();
    let mut i = 0;
    while i < ctx.edges.len() {
        let h = ctx.edges[i];
        if usable[h.0] == NONE && issuer_level(g, base, h) != NONE {
            candidates.push(h);
            roots.push(g.edges[h.0].subject);
        }
        i += 1;
    }
    if candidates.is_empty() {
        return;
    }
    let rows = search(g, &roots, &ctx.excluded, usable);
    let mut i = 0;
    while i < candidates.len() {
        let h = candidates[i];
        if issuer_level(g, &rows, h) != NONE {
            found.push(h);
        }
        i += 1;
    }
}

/// The level of `h`'s issuer over its subject.
fn issuer_level(g: &Graph, rows: &[Vec<Entry>], h: EdgeId) -> Level {
    let edge = &g.edges[h.0];
    level_in(&rows[edge.subject.0], edge.issuer)
}

/// Each uncovered edge's power, and [`NONE`] for a covered one.
fn uncovered(g: &Graph, covered: &[bool]) -> Vec<Level> {
    let mut out = Vec::new();
    let mut h = 0;
    while h < g.edges.len() {
        out.push(if covered[h] { NONE } else { g.edges[h].power });
        h += 1;
    }
    out
}

/// `usable`, less every edge whose issuer has no standing.
fn grounded(g: &Graph, usable: &[Level], rows: &[Vec<Entry>]) -> Vec<Level> {
    let mut out = Vec::new();
    let mut h = 0;
    while h < g.edges.len() {
        let live = issuer_level(g, rows, EdgeId(h)) != NONE;
        out.push(if live { usable[h] } else { NONE });
        h += 1;
    }
    out
}

/// Stratum 2, level: the least fixed point of covered edges' caps, rising from
/// `Relay`. An uncovered edge's cap is its power.
///
/// A live covered edge conveys at least `Relay`: being live means its issuer
/// has a grounded derivation that avoids its exclusion set. Each round raises
/// a cap to the lesser of the edge's power and its issuer's level on such a
/// derivation, under the current caps, and iteration stops when a round
/// changes nothing. Rising from the bottom is what keeps levels grounded: two
/// covered edges on each other's avoiding derivation cannot lift each other
/// above what some derivation outside the cycle supports. Caps only rise,
/// within the power, so the iteration terminates.
fn live_caps(g: &Graph, contexts: &[Context], live: Vec<Level>) -> Vec<Level> {
    let mut caps = live;
    let mut c = 0;
    while c < contexts.len() {
        lower_caps(&contexts[c].edges, &mut caps);
        c += 1;
    }
    loop {
        let mut next = caps.clone();
        let mut changed = false;
        let mut c = 0;
        while c < contexts.len() {
            changed = raise_caps(g, &contexts[c], &caps, &mut next) || changed;
            c += 1;
        }
        if !changed {
            return caps;
        }
        caps = next;
    }
}

/// Start each live edge in `edges` from `Relay`.
fn lower_caps(edges: &[EdgeId], caps: &mut [Level]) {
    let mut i = 0;
    while i < edges.len() {
        caps[edges[i].0] = weaker(caps[edges[i].0], RELAY);
        i += 1;
    }
}

/// One context's share of a round of caps. Returns whether any rose.
fn raise_caps(g: &Graph, ctx: &Context, caps: &[Level], next: &mut [Level]) -> bool {
    let mut live = Vec::new();
    let mut roots = Vec::new();
    let mut i = 0;
    while i < ctx.edges.len() {
        let h = ctx.edges[i];
        if caps[h.0] != NONE {
            live.push(h);
            roots.push(g.edges[h.0].subject);
        }
        i += 1;
    }
    if live.is_empty() {
        return false;
    }
    let rows = search(g, &roots, &ctx.excluded, caps);
    let mut raised = false;
    let mut i = 0;
    while i < live.len() {
        let h = live[i];
        let level = weaker(g.edges[h.0].power, issuer_level(g, &rows, h));
        raised = raise(&mut next[h.0], level) || raised;
        i += 1;
    }
    raised
}

/// Raise `cap` to `level`. Returns whether it rose.
fn raise(cap: &mut Level, level: Level) -> bool {
    let rises = level > *cap;
    if rises {
        *cap = level;
    }
    rises
}

/// The parameterized reachability search: the row of each root and of every
/// subject discovered along the way, to a fixed point across them, because
/// `subject` composes (a node's members inherit what the node reaches). An
/// excluded root reaches nothing. An edge conveys at most its entry in `caps`,
/// so one at [`NONE`] conveys nothing.
///
/// Each round recomputes every row in place, so later rows see earlier rows'
/// updates within the round, and stops when a whole round changes none. Levels
/// only grow and rows are only added, so it must stop.
fn search(g: &Graph, roots: &[Node], excluded: &[bool], caps: &[Level]) -> Rows {
    let n = g.about.len();
    let mut rows = no_rows(n);
    let mut queued = vec![false; n];
    let mut order = Vec::new();
    let mut i = 0;
    while i < roots.len() {
        enqueue(roots[i], &mut queued, &mut order);
        i += 1;
    }
    loop {
        let mut changed = false;
        let mut i = 0;
        while i < order.len() {
            let root = order[i];
            let row = widest(g, root, excluded, caps, &rows);
            if !same_row(&row, &rows[root.0]) {
                discover(g, &row, &mut queued, &mut order);
                rows[root.0] = row;
                changed = true;
            }
            i += 1;
        }
        if !changed {
            return rows;
        }
    }
}

/// Queue every subject in `row`. Any other node's row is itself alone, which
/// composes to nothing new.
fn discover(g: &Graph, row: &[Entry], queued: &mut [bool], order: &mut Vec<Node>) {
    let mut i = 0;
    while i < row.len() {
        let node = row[i].node;
        if !g.about[node.0].is_empty() {
            enqueue(node, queued, order);
        }
        i += 1;
    }
}

fn enqueue(node: Node, queued: &mut [bool], order: &mut Vec<Node>) {
    if !queued[node.0] {
        queued[node.0] = true;
        order.push(node);
    }
}

/// One widest-path pass rooted at `root`.
///
/// Steps along edges about `root` and into the members of any node reached,
/// taking members' levels from `rows` as computed so far.
///
/// Lazy Dijkstra over four levels: every step queues its node at its level,
/// and a step never raises a level, so once the queues above a level are done,
/// a node found in that level's queue has its final level. The first time
/// settles it into `best`; later entries for it are skipped. Each node is
/// expanded at most once, which bounds the loop.
fn widest(
    g: &Graph,
    root: Node,
    excluded: &[bool],
    caps: &[Level],
    rows: &[Vec<Entry>],
) -> Vec<Entry> {
    let mut best = vec![NONE; g.about.len()];
    // One queue per level. `NONE`'s takes the steps along dead edges, unread.
    let mut queues = no_lists(ADMIN as usize + 1);
    relax(excluded, root, ADMIN, &mut queues);
    let mut level = ADMIN;
    while level > NONE {
        let mut i = 0;
        while i < queues[level as usize].len() {
            let node = queues[level as usize][i];
            if best[node.0] == NONE {
                best[node.0] = level;
                step_along_edges(g, root, node, level, excluded, caps, &mut queues);
                if node != root {
                    step_into_members(&rows[node.0], level, excluded, &mut queues);
                }
            }
            i += 1;
        }
        level -= 1;
    }
    to_row(&best)
}

/// Queue the audience of every edge about `root` that `node`, settled at
/// `level`, issued.
fn step_along_edges(
    g: &Graph,
    root: Node,
    node: Node,
    level: Level,
    excluded: &[bool],
    caps: &[Level],
    queues: &mut [Vec<Node>],
) {
    let about = &g.about[root.0];
    let mut i = first_from(g, about, node);
    while i < about.len() && g.edges[about[i].0].issuer == node {
        let h = about[i];
        relax(
            excluded,
            g.edges[h.0].audience,
            weaker(level, caps[h.0]),
            queues,
        );
        i += 1;
    }
}

/// Queue every member of a node settled at `level`.
fn step_into_members(members: &[Entry], level: Level, excluded: &[bool], queues: &mut [Vec<Node>]) {
    let mut i = 0;
    while i < members.len() {
        relax(
            excluded,
            members[i].node,
            weaker(level, members[i].level),
            queues,
        );
        i += 1;
    }
}

/// Queue `node` at `level`, unless it is excluded.
fn relax(excluded: &[bool], node: Node, level: Level, queues: &mut [Vec<Node>]) {
    if !excluded[node.0] {
        queues[level as usize].push(node);
    }
}

/// The position in `about`, sorted by issuer, of the first edge whose issuer
/// is not below `issuer`.
pub fn first_from(g: &Graph, about: &[EdgeId], issuer: Node) -> usize {
    let mut lo = 0;
    let mut hi = about.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if g.edges[about[mid].0].issuer.0 < issuer.0 {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

/// The nodes with standing in `best`, in order.
fn to_row(best: &[Level]) -> Vec<Entry> {
    let mut row = Vec::new();
    let mut node = 0;
    while node < best.len() {
        let level = best[node];
        if level != NONE {
            row.push(Entry {
                node: Node(node),
                level,
            });
        }
        node += 1;
    }
    row
}

fn same_row(a: &[Entry], b: &[Entry]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i].node != b[i].node || a[i].level != b[i].level {
            return false;
        }
        i += 1;
    }
    true
}

/// Every edge's power.
fn powers(g: &Graph) -> Vec<Level> {
    let mut out = Vec::new();
    let mut h = 0;
    while h < g.edges.len() {
        out.push(g.edges[h].power);
        h += 1;
    }
    out
}

fn weaker(a: Level, b: Level) -> Level {
    if a < b {
        a
    } else {
        b
    }
}

fn no_lists(n: usize) -> Vec<Vec<Node>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        out.push(Vec::new());
        i += 1;
    }
    out
}

fn no_rows(n: usize) -> Rows {
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        out.push(Vec::new());
        i += 1;
    }
    out
}
