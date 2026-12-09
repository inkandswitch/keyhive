//! What `keyhive_core` asks of a Keyline store, on an account-shaped set.
//!
//! An account owns `docs` documents. Two humans administer an owners group,
//! which roots every document and four teams of twelve. Each document is
//! shared with one team, every eighth also with an outsider, and a few of
//! those shares are revoked.
//!
//! - `cold_members`: the first query after an insert, which evaluates the
//!   whole set.
//! - `reachable_docs`: `effective_power` over every subject for one member,
//!   from a warm evaluation, as `docs_reachable_by_agent` does.
//! - `reachable_docs_again`: the same, a second time with no insert between.
//! - `insert_then_reachable_docs`: one new share of one document, then the
//!   same sweep, as a sync round does.
//! - `insert_member_then_reachable_docs`: the same round after a new member
//!   joins a team, which a quarter of the documents are shared with.
//! - `insert_owner_then_reachable_docs`: the same round after a new owner
//!   joins the owners group, which roots every document.
//! - `closures`: `closure` of every subject, as `certificates_for_agent`
//!   does.
//! - `closures_again`: the same, a second time with no insert between.
//! - `ingest`: insert the set one certificate at a time with a query after
//!   each, as a sync that checks what it receives.
//! - `revoked_reachable_docs`: `reachable_docs` after an owner revokes a
//!   share of every document, so every closure holds a revocation that
//!   applies.
//! - `spammed_reachable_docs`: `reachable_docs` after an outsider with no
//!   standing revokes every document's team share, which changes nothing.
//! - `certificates_again`: every certificate in the set, a second time with
//!   no insert between, as an archive or a full sync asks.
//!
//! Each workload samples for at most 30 s, which the reference's `ingest`
//! at 1024 documents reaches in a couple of samples.
//!
//! Run with `cargo bench -p keyline_memory --bench bench_workloads`.

use divan::Bencher;
use ed25519_dalek::SigningKey;
use keyhive_crypto::identifier::Identifier;
use keyline::{
    certificate::VerifiedCertificate,
    power::Power,
    test_utils::{assume_verified, delegation, revocation, Statement},
};

fn main() {
    divan::main();
}

const TEAMS: u32 = 4;
const TEAM_SIZE: u32 = 12;
const SIZES: [u32; 4] = [8, 32, 128, 1024];

fn ident(n: u32) -> Identifier {
    let mut seed = [0xA5; 32];
    seed[..4].copy_from_slice(&n.to_le_bytes());
    Identifier::from(&SigningKey::from(seed))
}

struct Account {
    certs: Vec<Statement<()>>,
    /// A share of the last document with a newcomer, not in `certs`.
    late_share: Statement<()>,
    /// A newcomer joining a team, not in `certs`.
    late_member: Statement<()>,
    /// A newcomer joining the owners group, not in `certs`.
    late_owner: Statement<()>,
    /// A share of every document with a guest, each revoked by an owner.
    revoked: Vec<Statement<()>>,
    /// A revocation of every document's team share by a key with no
    /// standing anywhere.
    spam: Vec<Statement<()>>,
    doc: Identifier,
    member: Identifier,
}

fn account(docs: u32) -> Account {
    let alice = ident(1);
    let bob = ident(2);
    let owners = ident(3);
    let team = |t: u32| ident(10 + t);
    let member = |t: u32, m: u32| ident(100 + t * TEAM_SIZE + m);
    let doc = |i: u32| ident(10_000 + i);
    let outsider = |i: u32| ident(20_000 + i);

    let mut certs: Vec<Statement<()>> = vec![
        delegation(owners, alice, owners, Power::Admin).into(),
        delegation(owners, bob, owners, Power::Admin).into(),
    ];
    for t in 0..TEAMS {
        certs.push(delegation(team(t), owners, team(t), Power::Admin).into());
        for m in 0..TEAM_SIZE {
            let level = if m % 3 == 0 { Power::Edit } else { Power::Read };
            certs.push(delegation(alice, member(t, m), team(t), level).into());
        }
    }
    for i in 0..docs {
        certs.push(delegation(doc(i), owners, doc(i), Power::Admin).into());
        certs.push(delegation(alice, team(i % TEAMS), doc(i), Power::Edit).into());
        if i % 8 == 0 {
            let share = delegation(alice, outsider(i), doc(i), Power::Read);
            certs.push(share.into());
            if i % 16 == 0 {
                certs.push(revocation(bob, share.digest()).into());
            }
        }
    }
    let leaver = delegation(alice, member(0, 1), team(0), Power::Read);
    certs.push(revocation(bob, leaver.digest()).into());

    let mut revoked = Vec::new();
    let mut spam = Vec::new();
    let spammer = ident(40_000);
    for i in 0..docs {
        let guest = delegation(alice, ident(50_000 + i), doc(i), Power::Read);
        revoked.push(guest.into());
        revoked.push(revocation(bob, guest.digest()).into());
        let share = delegation(alice, team(i % TEAMS), doc(i), Power::Edit);
        spam.push(revocation(spammer, share.digest()).into());
    }

    Account {
        certs,
        revoked,
        spam,
        late_share: delegation(alice, ident(30_000), doc(docs - 1), Power::Read).into(),
        late_member: delegation(alice, ident(31_000), team(0), Power::Read).into(),
        late_owner: delegation(alice, ident(32_000), owners, Power::Admin).into(),
        doc: doc(0),
        member: member(0, 0),
    }
}

fn verified(certs: &[Statement<()>]) -> Vec<VerifiedCertificate<()>> {
    certs.iter().cloned().map(assume_verified).collect()
}

fn subject_of(cert: &VerifiedCertificate<()>) -> Option<Identifier> {
    match cert {
        VerifiedCertificate::Delegation(v) => Some(v.payload().subject),
        VerifiedCertificate::Revocation(_) => None,
    }
}

macro_rules! workloads {
    ($name:ident, $state:ty) => {
        mod $name {
            use super::*;

            type S = $state;

            fn build(certs: &[Statement<()>]) -> S {
                let mut state = S::new();
                state.insert_all(verified(certs));
                state
            }

            #[allow(
                unused_mut,
                reason = "only `MemoryKeyline`'s state takes `&mut` to query"
            )]
            fn warm(certs: &[Statement<()>], doc: Identifier) -> S {
                let mut state = build(certs);
                state.members(doc);
                state
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn cold_members(bencher: Bencher, docs: u32) {
                let a = account(docs);
                bencher
                    .with_inputs(|| build(&a.certs))
                    .bench_refs(|s| s.members(a.doc));
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn reachable_docs(bencher: Bencher, docs: u32) {
                let a = account(docs);
                bencher
                    .with_inputs(|| warm(&a.certs, a.doc))
                    .bench_refs(|s| sweep(s, a.member));
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn reachable_docs_again(bencher: Bencher, docs: u32) {
                let a = account(docs);
                bencher
                    .with_inputs(|| {
                        let mut state = warm(&a.certs, a.doc);
                        sweep(&mut state, a.member);
                        state
                    })
                    .bench_refs(|s| sweep(s, a.member));
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn insert_then_reachable_docs(bencher: Bencher, docs: u32) {
                sync_round(bencher, docs, |a| a.late_share.clone());
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn insert_member_then_reachable_docs(bencher: Bencher, docs: u32) {
                sync_round(bencher, docs, |a| a.late_member.clone());
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn insert_owner_then_reachable_docs(bencher: Bencher, docs: u32) {
                sync_round(bencher, docs, |a| a.late_owner.clone());
            }

            /// From a warm store, insert one certificate, then sweep.
            fn sync_round(bencher: Bencher, docs: u32, late: fn(&Account) -> Statement<()>) {
                let a = account(docs);
                bencher
                    .with_inputs(|| {
                        let mut state = warm(&a.certs, a.doc);
                        sweep(&mut state, a.member);
                        (state, assume_verified(late(&a)))
                    })
                    .bench_values(|(mut s, cert)| {
                        s.insert(cert);
                        let reachable = sweep(&mut s, a.member);
                        // Returned, so the store is dropped outside the timing.
                        (reachable, s)
                    });
            }

            fn sweep(s: &mut S, member: Identifier) -> usize {
                s.subjects()
                    .into_iter()
                    .filter_map(|subject| s.effective_power(subject, member))
                    .count()
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn closures(bencher: Bencher, docs: u32) {
                let a = account(docs);
                bencher
                    .with_inputs(|| warm(&a.certs, a.doc))
                    .bench_refs(|s| all_closures(s));
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn closures_again(bencher: Bencher, docs: u32) {
                let a = account(docs);
                bencher
                    .with_inputs(|| {
                        let mut state = warm(&a.certs, a.doc);
                        all_closures(&mut state);
                        state
                    })
                    .bench_refs(|s| all_closures(s));
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn revoked_reachable_docs(bencher: Bencher, docs: u32) {
                let a = account(docs);
                let certs = [a.certs.clone(), a.revoked.clone()].concat();
                bencher
                    .with_inputs(|| warm(&certs, a.doc))
                    .bench_refs(|s| sweep(s, a.member));
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn spammed_reachable_docs(bencher: Bencher, docs: u32) {
                let a = account(docs);
                let certs = [a.certs.clone(), a.spam.clone()].concat();
                bencher
                    .with_inputs(|| warm(&certs, a.doc))
                    .bench_refs(|s| sweep(s, a.member));
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn certificates_again(bencher: Bencher, docs: u32) {
                let a = account(docs);
                bencher
                    .with_inputs(|| {
                        let state = warm(&a.certs, a.doc);
                        state.certificates();
                        state
                    })
                    .bench_refs(|s| s.certificates().len());
            }

            fn all_closures(s: &mut S) -> usize {
                s.subjects()
                    .into_iter()
                    .map(|subject| s.closure(subject).len())
                    .sum()
            }

            #[divan::bench(args = SIZES, max_time = 30)]
            fn ingest(bencher: Bencher, docs: u32) {
                let a = account(docs);
                bencher
                    .with_inputs(|| verified(&a.certs))
                    .bench_values(|certs| {
                        let mut state = S::new();
                        for cert in certs {
                            let subject = subject_of(&cert);
                            state.insert(cert);
                            if let Some(subject) = subject {
                                state.effective_power(subject, a.member);
                            }
                        }
                        state
                    });
            }
        }
    };
}

workloads!(memory, keyline_memory::state::State<()>);
workloads!(reference, keyline_memory::reference::state::State<()>);
