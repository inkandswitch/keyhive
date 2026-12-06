//! The value-form program from `design/keyline/implementation.md`
//! § Evaluation, executed naively: plain tuple fixpoints over `BTreeMap`s
//! (Jacobi iteration for levels, caps raised in place), with caps as a second
//! fixed point.

use super::Levels;
use crate::{
    delegation::Delegation,
    power::Power,
    test_utils::{
        conformance::gen::{ids, CertSet},
        Issued, Statement,
    },
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use keyhive_crypto::{digest::Digest, verifying_key::VerifyingKey};

/// What the oracle derives from a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    pub live: BTreeSet<Digest<Delegation>>,
    pub levels: Levels,
    /// Every delegation's cap, meaningful only for live ones.
    pub cap: BTreeMap<Digest<Delegation>, Power>,
}

struct Facts {
    nodes: BTreeSet<VerifyingKey>,
    dels: BTreeMap<Digest<Delegation>, Issued<Delegation>>,
    // Issuer and target only: `retain` has no bearing on authority, so the
    // oracle cannot read it even by accident.
    revocations: Vec<(VerifyingKey, Digest<Delegation>)>,
}

fn raise(m: &mut Levels, key: (VerifyingKey, VerifyingKey), l: Power) -> bool {
    match m.get(&key) {
        Some(current) if *current >= l => false,
        _ => {
            m.insert(key, l);
            true
        }
    }
}

/// `level(s, x, h, l)` for one exclusion set: rules 1-3 over `usable`
/// edges weighted by `cap`, every node in `exclude` refused. With
/// `exclude = ∅`, every edge usable and `cap = power`, this is stratum 1.
fn level(
    f: &Facts,
    exclude: &BTreeSet<VerifyingKey>,
    usable: &dyn Fn(&Digest<Delegation>) -> bool,
    cap: &dyn Fn(&Digest<Delegation>, &Issued<Delegation>) -> Power,
) -> Levels {
    let mut m: Levels = f
        .nodes
        .iter()
        .filter(|n| !exclude.contains(n))
        .map(|n| ((n.clone(), n.clone()), Power::Admin))
        .collect();

    loop {
        let mut changed = false;
        let snapshot = m.clone();

        for (h, d) in &f.dels {
            if !usable(h) || exclude.contains(&d.audience) {
                continue;
            }
            if let Some(l) = snapshot.get(&(d.subject.clone(), d.issuer.clone())) {
                changed |= raise(
                    &mut m,
                    (d.subject.clone(), d.audience.clone()),
                    (*l).min(cap(h, d)),
                );
            }
        }
        for ((s, n), l1) in &snapshot {
            if n == s {
                continue;
            }
            for ((n2, x), l2) in &snapshot {
                if n2 == n {
                    changed |= raise(&mut m, (s.clone(), x.clone()), (*l1).min(*l2));
                }
            }
        }

        if !changed {
            return m;
        }
    }
}

fn facts<W>(set: &CertSet<W>) -> Facts {
    let mut nodes: BTreeSet<VerifyingKey> = ids().collect();
    let mut dels = BTreeMap::new();
    let mut revocations = Vec::new();
    for c in &set.certs {
        match c {
            Statement::Delegation(d) => {
                nodes.extend([d.issuer.clone(), d.audience.clone(), d.subject.clone()]);
                dels.insert(d.digest(), d.clone());
            }
            Statement::Revocation(r) => {
                nodes.insert(r.issuer.clone());
                revocations.push((r.issuer.clone(), r.revoke));
            }
        }
    }
    Facts {
        nodes,
        dels,
        revocations,
    }
}

/// Stratum 1 alone: `reaches` over the pool, blind to revocations.
pub fn reaches<W>(set: &CertSet<W>) -> Levels {
    level(&facts(set), &BTreeSet::new(), &|_| true, &|_, d| d.power)
}

/// Both strata: the live set and the caps, each a least fixed point, then
/// the live levels.
pub fn evaluate<W>(set: &CertSet<W>) -> Evaluation {
    let f = facts(set);
    let none = BTreeSet::new();

    let reaches = level(&f, &none, &|_| true, &|_, d| d.power);
    let admin_reach = |k: VerifyingKey| -> BTreeSet<VerifyingKey> {
        let mut s: BTreeSet<VerifyingKey> = f
            .nodes
            .iter()
            .filter(|n| reaches.get(&((*n).clone(), k.clone())) == Some(&Power::Admin))
            .cloned()
            .collect();
        s.insert(k);
        s
    };
    let mut covered: BTreeMap<Digest<Delegation>, BTreeSet<VerifyingKey>> = BTreeMap::new();
    for (issuer, revoke) in &f.revocations {
        covered
            .entry(*revoke)
            .or_default()
            .extend(admin_reach(issuer.clone()));
    }
    let revoked_by_audience = |h: &Digest<Delegation>, audience: VerifyingKey| {
        f.revocations
            .iter()
            .any(|(issuer, revoke)| revoke == h && *issuer == audience)
    };

    let mut live: BTreeSet<Digest<Delegation>> = BTreeSet::new();
    loop {
        let added: Vec<Digest<Delegation>> = f
            .dels
            .iter()
            .filter(|(h, d)| !live.contains(*h) && !revoked_by_audience(h, d.audience.clone()))
            .filter(|(h, d)| {
                let exclude = covered.get(*h).cloned().unwrap_or_default();
                level(&f, &exclude, &|x| live.contains(x), &|_, d| d.power)
                    .contains_key(&(d.subject.clone(), d.issuer.clone()))
            })
            .map(|(h, _)| *h)
            .collect();
        if added.is_empty() {
            break;
        }
        live.extend(added);
    }

    // Caps rise from `Relay`: a live edge conveys at least that, and only
    // a grounded derivation can raise it further.
    let mut cap: BTreeMap<Digest<Delegation>, Power> =
        f.dels.keys().map(|h| (*h, Power::Relay)).collect();
    loop {
        let mut changed = false;
        for (h, d) in &f.dels {
            if !live.contains(h) {
                continue;
            }
            let exclude = covered.get(h).cloned().unwrap_or_default();
            let current = cap.clone();
            let at_iss = level(&f, &exclude, &|x| live.contains(x), &|x, d| {
                current[x].min(d.power)
            })[&(d.subject.clone(), d.issuer.clone())];
            let next = d.power.min(at_iss);
            if next > cap[h] {
                cap.insert(*h, next);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let levels = level(&f, &none, &|x| live.contains(x), &|x, d| {
        cap[x].min(d.power)
    });
    Evaluation { live, levels, cap }
}
