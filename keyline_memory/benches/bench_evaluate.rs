//! Evaluation cost of the reference evaluator,
//! `keyline_memory::reference::state::State`, on three shapes:
//!
//! - `realistic`: one document, a root role, three member roles with `n`
//!   humans each, a handful of revocations. What a query costs in the common case.
//! - `club_ladder`: `k` roles, each administered by the previous: the quadratic
//!   fact-space shape from `design/keyline/evaluation-notes.md` §7.
//! - `revocation_spree`: one ex-admin revokes `k` certificates; with context
//!   dedup this should scale like one dispute, not `k`.
//!
//! Every input is a fresh `State`, so each query pays for a full evaluation
//! (the first query after an insert); `realistic_members_cached` measures a
//! query served from the cached evaluation instead.
//!
//! Run with `cargo bench -p keyline_memory`.

use divan::Bencher;
use keyhive_crypto::identifier::Identifier;
use keyline::{
    power::Power,
    test_utils::{assume_verified, delegation, id, revocation, Statement},
};
use keyline_memory::reference::state::State;

fn main() {
    divan::main();
}

const DOC: u8 = 1;
const OWNERS: u8 = 2;
const ROLES: [u8; 3] = [3, 4, 5];
const FIRST_HUMAN: u8 = 10;
/// Identities outside the generated population, for one-off certificates.
const LADDER_LEAF: u8 = 250;
const LATE_JOINER: u8 = 251;

fn d(issuer: u8, audience: u8, subject: u8, power: Power) -> Statement<()> {
    delegation(id(issuer), id(audience), id(subject), power).into()
}

fn build(certs: Vec<Statement<()>>) -> State<()> {
    let mut g = State::new();
    g.insert_all(certs.into_iter().map(assume_verified));
    g
}

/// Doc rooted at Owners (two admins); three roles supplied into Doc at
/// Edit/Read/Relay, each rooted at Owners, with `n` humans; two revocations.
fn realistic(n: u8) -> State<()> {
    let mut certs = vec![
        d(DOC, OWNERS, DOC, Power::Admin),
        d(OWNERS, FIRST_HUMAN, OWNERS, Power::Admin),
        d(OWNERS, FIRST_HUMAN + 1, OWNERS, Power::Admin),
    ];
    let mut next = FIRST_HUMAN + 2;
    for (role, level) in ROLES.iter().zip([Power::Edit, Power::Read, Power::Relay]) {
        certs.push(d(FIRST_HUMAN, *role, DOC, level));
        certs.push(d(*role, OWNERS, *role, Power::Admin));
        for _ in 0..n {
            certs.push(d(FIRST_HUMAN, next, *role, Power::Edit));
            next = next.wrapping_add(1);
        }
    }
    let mut g: State<()> = build(certs);
    // Two revocations: one by an Owner (covers), one by a member (inert).
    let victim = delegation(
        id(FIRST_HUMAN),
        id(FIRST_HUMAN + 3),
        id(ROLES[0]),
        Power::Edit,
    );
    g.insert(assume_verified(revocation(
        id(FIRST_HUMAN + 1),
        victim.digest(),
    )));
    g.insert(assume_verified(revocation(
        id(FIRST_HUMAN + 4),
        victim.digest(),
    )));
    g
}

/// role₁ … roleₖ, each rooted at the previous one (which administers it) and
/// supplied into Doc at Admin, with one human at the bottom.
fn club_ladder(k: u8) -> State<()> {
    let mut certs = vec![d(DOC, OWNERS, DOC, Power::Admin)];
    let mut prev = OWNERS;
    for i in 0..k {
        let role = FIRST_HUMAN + i;
        certs.push(d(role, prev, role, Power::Admin)); // role rooted at prev
        certs.push(d(prev, role, DOC, Power::Admin)); // and supplied into Doc
        prev = role;
    }
    certs.push(d(prev, LADDER_LEAF, prev, Power::Edit));
    build(certs)
}

/// An Owner is removed and then revokes `k` roster certificates; all share one
/// exclusion set.
fn revocation_spree(k: u8) -> State<()> {
    let mut g = realistic(k);
    let removed = delegation(id(OWNERS), id(FIRST_HUMAN + 1), id(OWNERS), Power::Admin);
    g.insert(assume_verified(revocation(
        id(FIRST_HUMAN),
        removed.digest(),
    )));
    for i in 0..k {
        let target = delegation(
            id(FIRST_HUMAN),
            id(FIRST_HUMAN + 2 + i),
            id(ROLES[0]),
            Power::Edit,
        );
        g.insert(assume_verified(revocation(
            id(FIRST_HUMAN + 1),
            target.digest(),
        )));
    }
    g
}

fn doc() -> Identifier {
    id(DOC)
}

#[divan::bench(args = [10, 30, 60])]
fn realistic_members(bencher: Bencher, n: u8) {
    bencher
        .with_inputs(|| realistic(n))
        .bench_refs(|g| g.members(doc()));
}

#[divan::bench(args = [10, 30, 60])]
fn realistic_members_cached(bencher: Bencher, n: u8) {
    bencher
        .with_inputs(|| {
            let g = realistic(n);
            g.members(doc());
            g
        })
        .bench_refs(|g| g.members(doc()));
}

#[divan::bench(args = [10, 30, 60])]
fn realistic_effective_power(bencher: Bencher, n: u8) {
    bencher
        .with_inputs(|| realistic(n))
        .bench_refs(|g| g.effective_power(doc(), id(FIRST_HUMAN + 5)));
}

#[divan::bench(args = [10, 30, 60])]
fn realistic_insert(bencher: Bencher, n: u8) {
    bencher
        .with_inputs(|| {
            (
                realistic(n),
                assume_verified(d(FIRST_HUMAN, LATE_JOINER, ROLES[1], Power::Read)),
            )
        })
        .bench_values(|(mut g, c)| g.insert(c));
}

#[divan::bench(args = [4, 8, 16, 32])]
fn club_ladder_members(bencher: Bencher, k: u8) {
    bencher
        .with_inputs(|| club_ladder(k))
        .bench_refs(|g| g.members(doc()));
}

#[divan::bench(args = [4, 8, 16, 32])]
fn revocation_spree_members(bencher: Bencher, k: u8) {
    bencher
        .with_inputs(|| revocation_spree(k))
        .bench_refs(|g| g.members(doc()));
}
