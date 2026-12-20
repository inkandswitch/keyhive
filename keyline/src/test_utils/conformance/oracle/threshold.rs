//! The threshold form from `design/keyline/implementation.md`, transcribed
//! rule for rule as naive set fixpoints, except that stratum 3 takes the
//! maximum threshold directly instead of through `shadowed`.
//!
//! Relation and rule names follow the document. A context is `None` for
//! `empty`, or `Some(c)` for covered certificate `c`.

use super::Levels;
use crate::{
    delegation::Delegation,
    power::Power,
    test_utils::{
        conformance::gen::{ids, CertSet},
        Statement,
    },
};
use alloc::{collections::BTreeSet, vec::Vec};
use keyhive_crypto::{digest::Digest, identifier::Identifier};

type Ctx = Option<Digest<Delegation>>;

/// What the threshold form derives from a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    pub effective: Levels,
    pub live: BTreeSet<Digest<Delegation>>,
}

pub fn evaluate<W>(set: &CertSet<W>) -> Evaluation {
    // stratum 0
    let mut node: BTreeSet<Identifier> = ids().collect();
    let mut delegation: BTreeSet<(
        Digest<Delegation>,
        Identifier,
        Identifier,
        Identifier,
        Power,
    )> = BTreeSet::new();
    let mut revocation: BTreeSet<(Identifier, Digest<Delegation>)> = BTreeSet::new();
    for c in &set.certs {
        match c {
            Statement::Delegation(d) => {
                node.extend([d.issuer, d.audience, d.subject]);
                delegation.insert((d.digest(), d.issuer, d.audience, d.subject, d.power));
            }
            Statement::Revocation(r) => {
                node.insert(r.issuer);
                revocation.insert((r.issuer, r.revoke));
            }
        }
    }
    let level = Power::ALL;
    let le = |l1: Power, l2: Power| l1 <= l2;

    // stratum 1
    let mut reaches: BTreeSet<(Power, Identifier, Identifier)> = level
        .iter()
        .flat_map(|l| node.iter().map(move |s| (*l, *s, *s)))
        .collect();
    loop {
        let mut new = Vec::new();
        for &(_, iss, aud, sub, can) in &delegation {
            for &l in level.iter().filter(|l| le(**l, can)) {
                for &s in &node {
                    if reaches.contains(&(l, s, sub))
                        && reaches.contains(&(l, sub, iss))
                        && !reaches.contains(&(l, s, aud))
                    {
                        new.push((l, s, aud));
                    }
                }
            }
        }
        if new.is_empty() {
            break;
        }
        reaches.extend(new);
    }

    // stratum 1b
    let admin_reach = |k: Identifier, n: Identifier| reaches.contains(&(Power::Admin, n, k));
    let covered_total: BTreeSet<Digest<Delegation>> = revocation
        .iter()
        .filter(|&&(i, c)| {
            delegation
                .iter()
                .any(|&(dc, di, da, _, _)| dc == c && (i == di || i == da))
        })
        .map(|&(_, c)| c)
        .collect();

    // governs_without(k, s, n): n holds Admin over s on Admin certificates
    // that neither their issuer nor their audience revoked, never touching k.
    let governs_without = |k: Identifier| {
        let mut governs: BTreeSet<(Identifier, Identifier)> =
            node.iter().filter(|s| **s != k).map(|s| (*s, *s)).collect();
        loop {
            let mut new = Vec::new();
            for &(c, iss, aud, sub, can) in &delegation {
                if can != Power::Admin || covered_total.contains(&c) || aud == k {
                    continue;
                }
                for &s in &node {
                    if governs.contains(&(s, sub))
                        && governs.contains(&(sub, iss))
                        && !governs.contains(&(s, aud))
                    {
                        new.push((s, aud));
                    }
                }
            }
            if new.is_empty() {
                return governs;
            }
            governs.extend(new);
        }
    };

    // A third party covers an Admin certificate only from above: when the
    // issuer's Admin over the subject does not survive without it.
    let mut covered: BTreeSet<(Digest<Delegation>, Identifier)> = BTreeSet::new();
    for &(i, c) in &revocation {
        for &(dc, di, da, sub, can) in &delegation {
            if dc != c || i == di || i == da {
                continue;
            }
            if can == Power::Admin && governs_without(i).contains(&(sub, di)) {
                continue;
            }
            covered.extend(node.iter().filter(|n| admin_reach(i, **n)).map(|n| (c, *n)));
        }
    }

    // contexts
    let ctx: BTreeSet<Ctx> = core::iter::once(None)
        .chain(covered.iter().map(|(c, _)| Some(*c)))
        .collect();
    let excl = |x: Ctx, n: Identifier| x.is_some_and(|c| covered.contains(&(c, n)));
    let own_ctx = |c: Digest<Delegation>| covered.iter().any(|(cc, _)| *cc == c).then_some(c);

    // stratum 2
    let mut live: BTreeSet<(Ctx, Power, Identifier, Identifier)> = BTreeSet::new();
    for &x in &ctx {
        for &s in node.iter().filter(|s| !excl(x, **s)) {
            for &l in &level {
                live.insert((x, l, s, s));
            }
        }
    }
    loop {
        let mut new = Vec::new();
        for &(c, iss, aud, sub, can) in &delegation {
            if covered_total.contains(&c) {
                continue;
            }
            let o = own_ctx(c);
            for &l in level.iter().filter(|l| le(**l, can)) {
                for &x in &ctx {
                    if excl(x, iss) || excl(o, iss) || excl(x, aud) {
                        continue;
                    }
                    for &s in &node {
                        if live.contains(&(x, l, s, sub))
                            && live.contains(&(x, l, sub, iss))
                            && live.contains(&(o, l, sub, iss))
                            && !live.contains(&(x, l, s, aud))
                        {
                            new.push((x, l, s, aud));
                        }
                    }
                }
            }
        }
        if new.is_empty() {
            break;
        }
        live.extend(new);
    }

    // stratum 3
    let mut effective = Levels::new();
    for &(x, l, s, n) in &live {
        if x.is_none() {
            let best = effective.entry((s, n)).or_insert(l);
            *best = (*best).max(l);
        }
    }
    let is_live = delegation
        .iter()
        .filter(|(c, iss, _, sub, _)| {
            !covered_total.contains(c)
                && level
                    .iter()
                    .any(|l| live.contains(&(own_ctx(*c), *l, *sub, *iss)))
        })
        .map(|(c, ..)| *c)
        .collect();
    Evaluation {
        effective,
        live: is_live,
    }
}
