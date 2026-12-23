//! Generators for small, mostly grounded certificate sets.
//!
//! Random 32-byte seeds give distinct keys with no relation to one another,
//! so every edge is ungrounded and evaluation never leaves the root. Instead
//! draw from a fixed pool of [`POOL`] deterministic identities, plant a root
//! edge for each subject (at Admin or Edit), and wire the rest at random.
//! Revocations mostly name delegations already in the set, and occasionally
//! one that is absent; a few delegations are re-issued past a revocation, and
//! some re-issues are revoked again. Most sets also get one of nine shapes
//! that random wiring rarely produces: a clamped delegation, two covered
//! delegations on each other's avoiding derivation, a three-deep role chain
//! (sometimes with a revocation through its composed reach), a clamped
//! delegation whose subject is a role, a duel between two admins of one
//! role, tiers (a role's founder against the supply into its role, and a
//! senior against a junior Admin member), a role rotated away from an
//! ex-admin, one delegation that two roles' admins may each revoke, and a
//! ranked group, its juniors sometimes nested at Admin instead. The later
//! shapes include each of their revocations at random, so the laws see both
//! sides of every claim.
//! `coverage` measures how often each structure occurs.

use crate::{
    delegation::Delegation,
    power::Power,
    revocation::Revocation,
    test_utils::{delegation, id, revocation, Issued, Statement},
};
use alloc::{collections::BTreeMap, vec::Vec};
use arbitrary::{Arbitrary, Result, Unstructured};
use keyhive_codec::traits::{Decode, Encode};
use keyhive_crypto::identifier::Identifier;

/// Number of identities in the pool; [`ids`] yields them.
pub const POOL: u8 = 8;

/// Every identity a generated set may mention.
pub fn ids() -> impl Iterator<Item = Identifier> {
    (1..=POOL).map(id)
}

/// A generated certificate set. Order is generation order; laws that care
/// about order permute it themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertSet<W> {
    pub certs: Vec<Statement<W>>,
}

impl<W: Clone + Encode + Decode> CertSet<W> {
    pub fn delegations(&self) -> impl Iterator<Item = &Issued<Delegation>> {
        self.certs.iter().filter_map(Statement::as_delegation)
    }

    pub fn revocations(&self) -> impl Iterator<Item = &Issued<Revocation<W>>> {
        self.certs.iter().filter_map(Statement::as_revocation)
    }

    /// The same set with every revocation removed.
    pub fn without_revocations(&self) -> CertSet<W> {
        CertSet {
            certs: self
                .certs
                .iter()
                .filter(|c| c.as_delegation().is_some())
                .cloned()
                .collect(),
        }
    }

    /// The same set in reverse order.
    pub fn reversed(&self) -> CertSet<W> {
        CertSet {
            certs: self.certs.iter().rev().cloned().collect(),
        }
    }

    /// The same set with every `retain` map emptied.
    pub fn without_watermarks(&self) -> CertSet<W> {
        CertSet {
            certs: self
                .certs
                .iter()
                .map(|c| match c {
                    Statement::Revocation(r) => revocation(r.issuer, r.revoke).into(),
                    Statement::Delegation(d) => (*d).into(),
                })
                .collect(),
        }
    }

    /// The same set with one certificate removed.
    pub fn without(&self, index: usize) -> CertSet<W> {
        let mut certs = self.certs.clone();
        certs.remove(index);
        CertSet { certs }
    }

    /// The same set in an order drawn from `seed`: a Fisher–Yates shuffle
    /// over a SplitMix64 stream: an unbiased shuffle for the seed.
    pub fn shuffled(&self, seed: u64) -> CertSet<W> {
        let mut state = seed;
        let mut next = move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let mut certs = self.certs.clone();
        for i in (1..certs.len()).rev() {
            let bound = u64::try_from(i + 1).expect("set sizes fit in u64");
            let j = usize::try_from(next() % bound).expect("j <= i");
            certs.swap(i, j);
        }
        CertSet { certs }
    }
}

fn pick_id(u: &mut Unstructured<'_>) -> Result<Identifier> {
    Ok(id(u.int_in_range(1..=POOL)?))
}

/// `N` distinct pool identities, none of them in `not`. A collision would
/// collapse a planted shape into something else.
fn distinct<const N: usize>(u: &mut Unstructured<'_>, not: &[u8]) -> Result<[Identifier; N]> {
    let mut rest: Vec<u8> = (1..=POOL).filter(|n| !not.contains(n)).collect();
    let mut out = [id(1); N];
    for slot in &mut out {
        *slot = id(rest.swap_remove(u.choose_index(rest.len())?));
    }
    Ok(out)
}

fn pick_power(u: &mut Unstructured<'_>) -> Result<Power> {
    Ok(Power::ALL[u.choose_index(Power::ALL.len())?])
}

/// Retention watermarks over pool subjects, for [`Revocation::retain`].
///
/// Often empty, so both codec paths occur. Evaluation must ignore whatever
/// lands here, and the naive oracle cannot read it at all, so running the
/// oracle laws with a variable-length `W` checks that the evaluator ignores
/// it too.
fn watermarks<'a, W: Arbitrary<'a>>(u: &mut Unstructured<'a>) -> Result<BTreeMap<Identifier, W>> {
    let mut watermarks = BTreeMap::new();
    for _ in 0..u.int_in_range(0..=2)? {
        watermarks.insert(pick_id(u)?, u.arbitrary()?);
    }

    Ok(watermarks)
}

impl<'a, W: Arbitrary<'a> + Clone + Encode + Decode> Arbitrary<'a> for CertSet<W> {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let mut certs: Vec<Statement<W>> = Vec::new();

        // Root edges: each subject grounds itself to some node, at Admin or,
        // so that nobody holds Admin over the subject, at Edit.
        let subjects = u.int_in_range(1..=3)?;
        let mut root_audience: Vec<u8> = Vec::new();
        for s in 1..=subjects {
            let audience = u.int_in_range(1..=POOL)?;
            root_audience.push(audience);
            let rooting = if u.arbitrary()? {
                Power::Admin
            } else {
                Power::Edit
            };
            certs.push(delegation(id(s), id(audience), id(s), rooting).into());
        }
        // Planted shapes avoid their subject and its root audience, whose
        // independent standing would otherwise mask what the shape tests.
        let clear_of = |s_n: u8| [s_n, root_audience[usize::from(s_n - 1)]];

        // Free-form delegations over any node in the pool as subject, so some
        // land on roles (composition) and some are ungrounded.
        for _ in 0..u.int_in_range(0..=10)? {
            let d = delegation(pick_id(u)?, pick_id(u)?, pick_id(u)?, u.arbitrary()?);
            certs.push(d.into());
        }

        // One planted shape, and half the time a second. Two shapes may share
        // nodes, so they also interact; more than two would make sets large,
        // and evaluation cost grows faster than set size while the laws
        // evaluate many times per set.
        let first = u.int_in_range(0..=9)?;
        let second = if u.arbitrary()? {
            u.int_in_range(0..=9)?
        } else {
            0
        };
        let planted = |n: u8| first == n || second == n;

        // Shape 1, clamping: a role `m` supplied into `s`; `k` administers
        // `m`; `e` is a member of `m` and also holds an independent, weaker
        // delegation over `s`; `e` delegates to `f`; `k` revokes that
        // delegation. Random wiring produces this rarely. The levels are chosen
        // so gating and clamping disagree unless another edge masks them: the
        // role route is strictly better than the independent one, the supply
        // is below Admin (else `s` is in `k`'s reach and the delegation is
        // dead), and the delegation asks for at least the role level.
        if planted(1) {
            let s_n = u.int_in_range(1..=subjects)?;
            let s = id(s_n);
            let [m, k, e, f] = distinct(u, &clear_of(s_n))?;
            let via_role = if u.arbitrary()? {
                Power::Edit
            } else {
                Power::Read
            };
            let independent = if via_role == Power::Edit && u.arbitrary()? {
                Power::Read
            } else {
                Power::Relay
            };
            let grant = delegation(e, f, s, Power::Admin);
            certs.extend::<[Statement<W>; 6]>([
                delegation(s, m, s, via_role).into(),
                delegation(m, k, m, Power::Admin).into(),
                delegation(k, e, m, Power::Admin).into(),
                delegation(s, e, s, independent).into(),
                grant.into(),
                revocation(k, grant.digest()).into(),
            ]);
        }

        // Shape 2, two chained clamps: `e` and `f` each stand through their
        // own role, `e` also holds a weaker direct delegation, and each
        // delegates to the other (and `f` to `g`), each revoked by its issuer's
        // role. Each delegation lies on the other's avoiding derivation, so a
        // cap computed as a greatest fixed point lets them certify each other.
        if planted(2) {
            let s_n = u.int_in_range(1..=subjects)?;
            let s = id(s_n);
            let [m1, e, m2, f, g] = distinct(u, &clear_of(s_n))?;
            let (h1, h2, h3) = (
                delegation(e, f, s, Power::Admin),
                delegation(f, e, s, Power::Admin),
                delegation(f, g, s, Power::Admin),
            );
            certs.extend::<[Statement<W>; 11]>([
                delegation(s, e, s, Power::Read).into(),
                delegation(s, m1, s, Power::Edit).into(),
                delegation(m1, e, m1, Power::Admin).into(),
                delegation(s, m2, s, Power::Edit).into(),
                delegation(m2, f, m2, Power::Admin).into(),
                h1.into(),
                h2.into(),
                h3.into(),
                revocation(m1, h1.digest()).into(),
                revocation(m2, h2.digest()).into(),
                revocation(m2, h3.digest()).into(),
            ]);
        }

        // Shape 3, a role chain three deep: `r1` is a member of `s`, `r2` of
        // `r1`, `r3` of `r2`, and `p` of `r3`, at random levels. Half the
        // time every hop is Admin, so `s` is in `p`'s reach only through three
        // compositions, and `p` revokes `s`'s root edge.
        if planted(3) {
            let s_n = u.int_in_range(1..=subjects)?;
            let s = id(s_n);
            let [r1, r2, r3, p] = distinct(u, &clear_of(s_n))?;
            let composed = u.arbitrary::<bool>()?;
            let hop = |u: &mut Unstructured<'a>| {
                if composed {
                    Ok(Power::Admin)
                } else {
                    pick_power(u)
                }
            };
            certs.extend::<[Statement<W>; 4]>([
                delegation(s, r1, s, hop(u)?).into(),
                delegation(r1, r2, r1, hop(u)?).into(),
                delegation(r2, r3, r2, hop(u)?).into(),
                delegation(r3, p, r3, hop(u)?).into(),
            ]);
            if composed {
                let root = certs[usize::from(s_n - 1)]
                    .as_delegation()
                    .expect("the first statements are the root edges")
                    .digest();
                certs.push(revocation(p, root).into());
            }
        }

        // Shape 4, shape 1 inside a role: `g` is supplied into `s`, and inside
        // `g` a member `e` of role `m` (administered by `k`) also holds a weaker
        // direct membership in `g`, delegates to `f` over `g`, and `k` revokes
        // that. `f`'s level over `g`, and so over `s`, is clamped to the direct
        // membership, in a subject that is not the one queried at the root.
        if planted(4) {
            let s_n = u.int_in_range(1..=subjects)?;
            let s = id(s_n);
            let [g, m, k, e, f] = distinct(u, &clear_of(s_n))?;
            let grant = delegation(e, f, g, Power::Admin);
            certs.extend::<[Statement<W>; 7]>([
                delegation(s, g, s, Power::Edit).into(),
                delegation(g, m, g, Power::Edit).into(),
                delegation(m, k, m, Power::Admin).into(),
                delegation(k, e, m, Power::Admin).into(),
                delegation(g, e, g, Power::Read).into(),
                grant.into(),
                revocation(k, grant.digest()).into(),
            ]);
        }

        // Shape 5, a duel: `b` and `c` are Admin members of the root role `o`,
        // and each may revoke the other's membership. Neither revocation takes
        // anything away: each membership is about `o`, which a peer's
        // revocation spares.
        if planted(5) {
            let s_n = u.int_in_range(1..=subjects)?;
            let s = id(s_n);
            let [o, b, c, x] = distinct(u, &clear_of(s_n))?;
            let rooting = if u.arbitrary()? {
                Power::Admin
            } else {
                Power::Edit
            };
            let (b_member, c_member) = (
                delegation(o, b, o, Power::Admin),
                delegation(o, c, o, Power::Admin),
            );
            certs.extend::<[Statement<W>; 4]>([
                delegation(s, o, s, rooting).into(),
                b_member.into(),
                c_member.into(),
                delegation(b, x, o, pick_power(u)?).into(),
            ]);
            if u.ratio(3, 4)? {
                certs.push(revocation(b, c_member.digest()).into());
            }
            if u.ratio(3, 4)? {
                certs.push(revocation(c, b_member.digest()).into());
            }
        }

        // Shape 6, seniority: `b` administers the root role `o` and supplies
        // role `m` into `s`; `c` founded `m`. `c` may revoke the supply into
        // its own role, which is inert: the supply routes above `c`. Half the
        // time `o` also administers `m`, so `b` reaches inside it and may
        // revoke `a`'s Admin membership. When `c` appointed `a`, the route
        // runs from `m` to `c` alone, so the revocation is inert: a founder
        // stands beside the senior role. When `b2`, another admin of `o`,
        // appointed `a`, the route passes `o`, and the revocation takes effect.
        if planted(6) {
            let s_n = u.int_in_range(1..=subjects)?;
            let s = id(s_n);
            let [o, b, m, c, a, b2] = distinct(u, &clear_of(s_n))?;
            let supply_level = if u.arbitrary()? {
                Power::Edit
            } else {
                Power::Read
            };
            let supply = delegation(b, m, s, supply_level);
            let tiered = u.arbitrary()?;
            let appointer = if tiered && u.arbitrary()? { b2 } else { c };
            let a_member = delegation(appointer, a, m, Power::Admin);
            certs.extend::<[Statement<W>; 6]>([
                delegation(s, o, s, Power::Admin).into(),
                delegation(o, b, o, Power::Admin).into(),
                delegation(o, b2, o, Power::Admin).into(),
                supply.into(),
                delegation(m, c, m, Power::Admin).into(),
                a_member.into(),
            ]);
            if tiered {
                certs.push(delegation(c, o, m, Power::Admin).into());
            }
            if u.arbitrary()? {
                certs.push(revocation(c, supply.digest()).into());
            }
            if u.arbitrary()? {
                certs.push(revocation(b, a_member.digest()).into());
            }
        }

        // Shape 7, rotation: role `m` is supplied into `s` at Edit, `k` once
        // administered it and may revoke `a`'s membership. `b` rotates: a
        // successor role `m2` with a fresh supply and `a` re-added, and the old
        // supply perhaps revoked. `k`'s revocations of the successor's edges
        // are inert, because `m2` was never in its reach.
        if planted(7) {
            let s_n = u.int_in_range(1..=subjects)?;
            let s = id(s_n);
            let [o, b, m, k, a, m2] = distinct(u, &clear_of(s_n))?;
            let supply = delegation(b, m, s, Power::Edit);
            let a_member = delegation(m, a, m, Power::Admin);
            let new_supply = delegation(b, m2, s, Power::Edit);
            let successor = delegation(b, a, m2, Power::Admin);
            certs.extend::<[Statement<W>; 8]>([
                delegation(s, o, s, Power::Admin).into(),
                delegation(o, b, o, Power::Admin).into(),
                supply.into(),
                delegation(m, k, m, Power::Admin).into(),
                a_member.into(),
                delegation(m2, b, m2, Power::Admin).into(),
                new_supply.into(),
                successor.into(),
            ]);
            if u.arbitrary()? {
                certs.push(revocation(k, a_member.digest()).into());
            }
            if u.arbitrary()? {
                certs.push(revocation(b, supply.digest()).into());
            }
            if u.arbitrary()? {
                certs.push(revocation(k, successor.digest()).into());
            }
            if u.arbitrary()? {
                certs.push(revocation(k, new_supply.digest()).into());
            }
        }

        // Shape 8, joint cover: roles `m1` (administered by `k1`) and `m2`
        // (by `k2`) are both supplied into `s` at Edit, `e` is an Admin member
        // of both, and `e` delegates to `f`. Either admin's revocation alone
        // leaves the other route; both together kill the delegation.
        if planted(8) {
            let s_n = u.int_in_range(1..=subjects)?;
            let s = id(s_n);
            let [m1, k1, m2, k2, e, f] = distinct(u, &clear_of(s_n))?;
            let h = delegation(e, f, s, Power::Admin);
            certs.extend::<[Statement<W>; 8]>([
                delegation(s, m1, s, Power::Edit).into(),
                delegation(m1, k1, m1, Power::Admin).into(),
                delegation(k1, e, m1, Power::Admin).into(),
                delegation(s, m2, s, Power::Edit).into(),
                delegation(m2, k2, m2, Power::Admin).into(),
                delegation(k2, e, m2, Power::Admin).into(),
                h.into(),
                revocation(k1, h.digest()).into(),
            ]);
            if u.ratio(2, 3)? {
                certs.push(revocation(k2, h.digest()).into());
            }
        }

        // Shape 9, a ranked group: a forwarder `t` with the tiers `sr` and
        // `jr` as Admin members, and `s` rooted at `t`. `jr`'s founding key
        // appoints only `sr`; `a` founds `sr` and appoints the junior `j1`,
        // who appoints `j2`. `jr` joins `t` by `t`'s founding key or, half the
        // time, by a hookup `a` signs. Half the time `jr` is instead nested as
        // an Admin member of `sr`, which makes the juniors admins of `sr`, so
        // that `j2`'s revocation of `j1` takes effect where under the
        // forwarder it is inert. Each revocation is included at random: a
        // junior against a junior, a junior against the senior, the senior
        // from above, and a junior against the hookup.
        if planted(9) {
            let s_n = u.int_in_range(1..=subjects)?;
            let s = id(s_n);
            let [t, sr, jr, a, j1, j2] = distinct(u, &clear_of(s_n))?;
            let senior = delegation(sr, a, sr, Power::Admin);
            let first = delegation(a, j1, jr, Power::Admin);
            let second = delegation(j1, j2, jr, Power::Admin);
            let joined = if u.arbitrary()? {
                delegation(a, jr, t, Power::Admin)
            } else {
                delegation(t, jr, t, Power::Admin)
            };
            let nested = u.arbitrary()?;
            certs.extend::<[Statement<W>; 7]>([
                delegation(s, t, s, Power::Admin).into(),
                delegation(t, sr, t, Power::Admin).into(),
                senior.into(),
                delegation(jr, sr, jr, Power::Admin).into(),
                first.into(),
                second.into(),
                if nested {
                    delegation(sr, jr, sr, Power::Admin)
                } else {
                    joined
                }
                .into(),
            ]);
            for (k, h) in [(j2, first), (j1, senior), (a, second)] {
                if u.arbitrary()? {
                    certs.push(revocation(k, h.digest()).into());
                }
            }
            if !nested && u.arbitrary()? {
                certs.push(revocation(j2, joined.digest()).into());
            }
        }

        // Occasionally, a revocation of a delegation that is not in the set.
        if u.ratio(1, 4)? {
            let absent = delegation(pick_id(u)?, pick_id(u)?, pick_id(u)?, pick_power(u)?);
            certs.push(revocation(pick_id(u)?, absent.digest()).into());
        }

        // Revocations naming delegations already present.
        for _ in 0..u.int_in_range(0..=4)? {
            let dels: Vec<Issued<Delegation>> = certs
                .iter()
                .filter_map(Statement::as_delegation)
                .copied()
                .collect();
            let target = dels[u.choose_index(dels.len())?];
            // A third of revocations are by the target's issuer and a third by
            // its audience, which random issuers rarely produce.
            let issuer = match u.int_in_range(0..=2)? {
                0 => target.issuer,
                1 => target.audience,
                _ => pick_id(u)?,
            };
            certs.push(
                revocation(issuer, target.digest())
                    .retaining(watermarks(u)?)
                    .into(),
            );
        }

        // Re-issues past a revocation, so heals and `citation` collisions
        // happen, and sometimes a revocation of the re-issue.
        let mut reissues: Vec<Issued<Delegation>> = Vec::new();
        for _ in 0..u.int_in_range(0..=2)? {
            let revocations: Vec<Issued<Revocation<W>>> = certs
                .iter()
                .filter_map(Statement::as_revocation)
                .cloned()
                .collect();
            if revocations.is_empty() {
                break;
            }
            let revoked = revocations[u.choose_index(revocations.len())?].clone();
            let Some(target) = certs
                .iter()
                .filter_map(Statement::as_delegation)
                .find(|d| d.digest() == revoked.revoke)
                .copied()
            else {
                continue;
            };
            let reissue = target.reissue(revoked.digest());
            reissues.push(reissue);
            certs.push(reissue.into());
        }
        if !reissues.is_empty() && u.arbitrary()? {
            let target = reissues[u.choose_index(reissues.len())?];
            certs.push(revocation(pick_id(u)?, target.digest()).into());
        }

        Ok(CertSet { certs })
    }
}
