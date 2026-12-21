//! What the generator's sets exercise.
//!
//! A law over generated sets checks only the shapes the generator produces.
//! [`features`] classifies one set by the structures evaluation cares about:
//! who revoked what, whether a revocation changes an answer, whether a clamp
//! bites, how deep roles nest. `generator_coverage` measures how often each
//! occurs and fails if one stops occurring, so a change to the generator that
//! drops a shape, or a harness that draws nothing, shows up as a failure
//! rather than as laws that pass on less.

use super::{
    gen::CertSet,
    oracle::naive::{self, Evaluation},
};
use crate::{delegation::Delegation, power::Power, test_utils::Issued};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::fmt;
use keyhive_codec::traits::{Decode, Encode};
use keyhive_crypto::{digest::Digest, identifier::Identifier};

/// A structure a set may exercise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Feature {
    /// A revocation of a delegation in the set, by its issuer.
    IssuerRevocation,

    /// A revocation of a delegation in the set, by its audience.
    AudienceRevocation,

    /// A revocation of a delegation in the set, by neither.
    ThirdPartyRevocation,

    /// A revocation of a delegation the set lacks.
    AbsentTarget,

    /// A delegation re-issued past a revocation.
    Reissue,

    /// A revocation of a re-issue.
    RevokedReissue,

    /// One certificate twice.
    Duplicate,

    /// A subject rooted only at Edit, so nobody holds Admin over it.
    EditRooted,

    /// A delegation that is never grounded, revocations or not.
    Ungrounded,

    /// Revocations change some level.
    RevocationMatters,

    /// A third-party revocation kills a delegation that revocations by its
    /// issuer or audience do not.
    ThirdPartyKills,

    /// A delegation dead only because something upstream of it is: no
    /// revocation names it.
    Cascade,

    /// A delegation with a third-party revocation that is still live, so
    /// its own context decides its cap.
    CoveredLive,

    /// A live delegation whose cap is below both its power and its issuer's
    /// live level: clamping and gating disagree.
    ClampBites,

    /// A root edge that a revocation kills: the subject is bricked.
    RootRevoked,

    /// A revocation whose removal changes nothing: inert, as a revocation
    /// above the revoker's reach must be.
    InertRevocation,

    /// A revocation that matters although its issuer no longer holds, live,
    /// the Admin standing it once held: the frozen reach of a removed admin.
    FrozenReach,

    /// One delegation revoked by two or more third parties.
    JointCover,

    /// Two keys each revoking, as a third party, a delegation to the other.
    Duel,

    /// A third party's revocation of an Admin delegation that takes effect:
    /// a removal from a tier above.
    AdminFromAbove,

    /// A third party's revocation of an Admin delegation that changes
    /// nothing, although the delegation's subject is in the revoker's admin
    /// reach: peer immunity.
    PeerImmune,

    /// Standing at Relay.
    RelayStanding,

    /// A member of a member: standing through two nested roles.
    NestedTwo,

    /// Standing through three nested roles.
    NestedThree,
}

impl Feature {
    /// Every feature, in report order.
    pub const ALL: [Feature; 24] = [
        Feature::IssuerRevocation,
        Feature::AudienceRevocation,
        Feature::ThirdPartyRevocation,
        Feature::AbsentTarget,
        Feature::Reissue,
        Feature::RevokedReissue,
        Feature::Duplicate,
        Feature::EditRooted,
        Feature::Ungrounded,
        Feature::RevocationMatters,
        Feature::ThirdPartyKills,
        Feature::Cascade,
        Feature::CoveredLive,
        Feature::ClampBites,
        Feature::RootRevoked,
        Feature::InertRevocation,
        Feature::FrozenReach,
        Feature::JointCover,
        Feature::Duel,
        Feature::AdminFromAbove,
        Feature::PeerImmune,
        Feature::RelayStanding,
        Feature::NestedTwo,
        Feature::NestedThree,
    ];
}

impl Feature {
    /// The share of generated sets, in percent, below which
    /// `generator_coverage` fails: about half the rate measured over 10,000
    /// sets, rounded down to a multiple of five and never below five.
    /// A deliberate change to the generator moves the rates; rerun the
    /// report with `--nocapture` and set each floor to about half the new rate.
    pub const fn floor(self) -> usize {
        match self {
            Feature::IssuerRevocation => 25,
            Feature::AudienceRevocation => 25,
            Feature::ThirdPartyRevocation => 45,
            Feature::AbsentTarget => 10,
            Feature::Reissue => 30,
            Feature::RevokedReissue => 15,
            Feature::Duplicate => 5,
            Feature::EditRooted => 25,
            Feature::Ungrounded => 40,
            Feature::RevocationMatters => 30,
            Feature::ThirdPartyKills => 15,
            Feature::Cascade => 5,
            Feature::CoveredLive => 30,
            Feature::ClampBites => 10,
            Feature::RootRevoked => 30,
            Feature::InertRevocation => 40,
            Feature::FrozenReach => 10,
            Feature::JointCover => 5,
            Feature::Duel => 5,
            Feature::AdminFromAbove => 15,
            Feature::PeerImmune => 20,
            Feature::RelayStanding => 10,
            Feature::NestedTwo => 40,
            Feature::NestedThree => 20,
        }
    }
}

impl fmt::Display for Feature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Every feature `set` exercises.
pub fn features<W: Clone + Encode + Decode>(set: &CertSet<W>) -> BTreeSet<Feature> {
    let mut out = BTreeSet::new();
    let dels: BTreeMap<Digest<Delegation>, Issued<Delegation>> =
        set.delegations().map(|d| (d.digest(), *d)).collect();

    // structure
    let mut seen = BTreeSet::new();
    for d in set.delegations() {
        if !seen.insert(d.digest()) {
            out.insert(Feature::Duplicate);
        }
        if d.citation.is_some() {
            out.insert(Feature::Reissue);
        }
    }
    let roots = |p: Power| -> BTreeSet<Identifier> {
        set.delegations()
            .filter(|d| d.issuer == d.subject && d.power == p)
            .map(|d| d.subject)
            .collect()
    };
    if roots(Power::Edit)
        .difference(&roots(Power::Admin))
        .next()
        .is_some()
    {
        out.insert(Feature::EditRooted);
    }
    let mut revoked_by: BTreeMap<Digest<Delegation>, Vec<Identifier>> = BTreeMap::new();
    for r in set.revocations() {
        match dels.get(&r.revoke) {
            None => {
                out.insert(Feature::AbsentTarget);
            }
            Some(target) => {
                out.insert(if r.issuer == target.issuer {
                    Feature::IssuerRevocation
                } else if r.issuer == target.audience {
                    Feature::AudienceRevocation
                } else {
                    Feature::ThirdPartyRevocation
                });
                if target.citation.is_some() {
                    out.insert(Feature::RevokedReissue);
                }
                revoked_by.entry(r.revoke).or_default().push(r.issuer);
            }
        }
    }

    // evaluation
    let positive = naive::evaluate(&set.without_revocations());
    let live = naive::evaluate(set);
    if positive.levels != live.levels {
        out.insert(Feature::RevocationMatters);
    }
    for (h, d) in &dels {
        let total = revoked_by
            .get(h)
            .is_some_and(|ks| ks.iter().any(|k| *k == d.issuer || *k == d.audience));
        let third_party = revoked_by
            .get(h)
            .is_some_and(|ks| ks.iter().any(|k| *k != d.issuer && *k != d.audience));
        let grounded = positive.live.contains(h);
        let is_live = live.live.contains(h);
        if !grounded {
            out.insert(Feature::Ungrounded);
        }
        if grounded && !is_live && !total && third_party {
            out.insert(Feature::ThirdPartyKills);
        }
        if grounded && !is_live && !revoked_by.contains_key(h) {
            out.insert(Feature::Cascade);
        }
        if is_live && third_party {
            out.insert(Feature::CoveredLive);
        }
        if is_live && clamp_bites(&live, d, live.cap[h]) {
            out.insert(Feature::ClampBites);
        }
        if d.issuer == d.subject && grounded && !is_live {
            out.insert(Feature::RootRevoked);
        }
        if revoked_by.get(h).is_some_and(|ks| {
            ks.iter()
                .filter(|k| **k != d.issuer && **k != d.audience)
                .collect::<BTreeSet<_>>()
                .len()
                >= 2
        }) {
            out.insert(Feature::JointCover);
        }
    }
    for (i, c) in set.certs.iter().enumerate() {
        let Some(r) = c.as_revocation() else { continue };
        let without = naive::evaluate(&set.without(i));
        if without.levels == live.levels && without.live == live.live {
            out.insert(Feature::InertRevocation);
            if dels.get(&r.revoke).is_some_and(|d| {
                d.power == Power::Admin
                    && r.issuer != d.issuer
                    && r.issuer != d.audience
                    && positive.levels.get(&(d.subject, r.issuer)) == Some(&Power::Admin)
            }) {
                out.insert(Feature::PeerImmune);
            }
            continue;
        }
        if admin_over(&positive, r.issuer) != admin_over(&live, r.issuer) {
            out.insert(Feature::FrozenReach);
        }
        if dels.get(&r.revoke).is_some_and(|d| {
            d.power == Power::Admin && r.issuer != d.issuer && r.issuer != d.audience
        }) {
            out.insert(Feature::AdminFromAbove);
        }
    }
    let third_party: Vec<(Identifier, Identifier)> = set
        .revocations()
        .filter_map(|r| {
            let d = dels.get(&r.revoke)?;
            (r.issuer != d.issuer && r.issuer != d.audience).then_some((r.issuer, d.audience))
        })
        .collect();
    if third_party
        .iter()
        .any(|(k, a)| k != a && third_party.contains(&(*a, *k)))
    {
        out.insert(Feature::Duel);
    }
    if live.levels.values().any(|l| *l == Power::Relay) {
        out.insert(Feature::RelayStanding);
    }
    let depth = nesting(set, &live);
    if depth >= 2 {
        out.insert(Feature::NestedTwo);
    }
    if depth >= 3 {
        out.insert(Feature::NestedThree);
    }

    out
}

/// Every node `k` holds Admin over, besides itself.
fn admin_over(e: &Evaluation, k: Identifier) -> BTreeSet<Identifier> {
    e.levels
        .iter()
        .filter(|((s, x), l)| *x == k && *s != k && **l == Power::Admin)
        .map(|((s, _), _)| *s)
        .collect()
}

/// The cap is below what gating would give: the issuer's live level over the
/// subject, clamped by the power.
fn clamp_bites(e: &Evaluation, d: &Issued<Delegation>, cap: Power) -> bool {
    let issuer = if d.issuer == d.subject {
        Some(Power::Admin)
    } else {
        e.levels.get(&(d.subject, d.issuer)).copied()
    };
    issuer.is_some_and(|l| cap < l.min(d.power))
}

/// The deepest role nesting behind any live standing: the longest chain
/// `s → r₁ → … → x` in which each step is a live delegation whose subject is
/// the previous node. Depth 1 is plain membership.
fn nesting<W: Clone + Encode + Decode>(set: &CertSet<W>, e: &Evaluation) -> usize {
    let members: BTreeSet<(Identifier, Identifier)> = set
        .delegations()
        .filter(|d| e.live.contains(&d.digest()) && d.subject != d.audience)
        .map(|d| (d.subject, d.audience))
        .collect();
    let subjects: BTreeSet<Identifier> = members.iter().map(|(s, _)| *s).collect();
    let mut deepest = 0;
    for s in subjects {
        // breadth first, stopping at three: deeper nesting is not measured
        let mut frontier = BTreeSet::from([s]);
        let mut visited = BTreeSet::from([s]);
        for depth in 1..=3 {
            frontier = members
                .iter()
                .filter(|(from, to)| frontier.contains(from) && !visited.contains(to))
                .map(|(_, to)| *to)
                .collect();
            if frontier.is_empty() {
                break;
            }
            visited.extend(&frontier);
            deepest = deepest.max(depth);
        }
    }
    deepest
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{eprintln, sync::Mutex};

    /// How often each feature occurs in the sets the laws see, printed with
    /// `--nocapture`. With enough sets to tell, each feature must reach its
    /// [`Feature::floor`]: at 500 sets the rarest is about 4.5 standard
    /// deviations above its floor, so a failure means the generator changed.
    #[test]
    fn generator_coverage() {
        static COUNTS: Mutex<(usize, usize, usize, BTreeMap<Feature, usize>)> =
            Mutex::new((0, 0, 0, BTreeMap::new()));
        bolero::check!()
            .with_generator(keyhive_codec::laws::arbitrary::<CertSet<Vec<u8>>>())
            .for_each(|set| {
                let found = features(set);
                let mut counts = COUNTS.lock().expect("counts lock");
                counts.0 += 1;
                counts.1 += set.certs.len();
                counts.2 = counts.2.max(set.certs.len());
                for f in found {
                    *counts.3.entry(f).or_default() += 1;
                }
            });
        let (sets, total, largest, counts) = &*COUNTS.lock().expect("counts lock");
        assert!(*sets > 0, "bolero generated no sets");
        eprintln!(
            "{sets} sets, {:.1} certificates each on average, {largest} at most",
            *total as f64 / *sets as f64
        );
        for f in Feature::ALL {
            let n = counts.get(&f).copied().unwrap_or_default();
            eprintln!("{:>6.1}%  {f}", 100.0 * n as f64 / *sets as f64);
        }
        if *sets >= 500 {
            for f in Feature::ALL {
                let n = counts.get(&f).copied().unwrap_or_default();
                assert!(
                    n * 100 >= f.floor() * *sets,
                    "{f} occurs in {n} of {sets} sets, below its floor of {}%",
                    f.floor()
                );
            }
        }
    }
}
