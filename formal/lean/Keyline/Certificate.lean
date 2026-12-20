import Keyline.Power

/-!
# Certificates

The facts of stratum 0. A node is a natural number: Keyline attaches no
meaning to which key is a person, a role or a document, so neither does the
model.

A delegation is identified by its fields, standing in for its digest. Two
Rust delegations have one digest exactly when issuer, audience, subject,
power and citation agree, so structural equality is digest equality under
collision resistance. `citation` is a label: evaluation never reads it, and
it exists only so that a re-issue past a revocation is a different
delegation. A number stands in for the cited revocation's digest.

A revocation names the delegation it revokes directly, so it cannot name a
revocation. `retain` is omitted: evaluation never reads it.
-/

namespace Keyline

abbrev Node := Nat

structure Delegation where
  issuer : Node
  audience : Node
  subject : Node
  power : Power
  citation : Option Nat := none
deriving DecidableEq, Repr, Inhabited

structure Revocation where
  issuer : Node
  revoke : Delegation
deriving DecidableEq, Repr, Inhabited

/-- A certificate set. The order and duplicates of its certificates change no
answer; `size` widens the universe of nodes beyond the ones the certificates
mention. -/
structure CertSet where
  size : Nat := 0
  delegations : List Delegation := []
  revocations : List Revocation := []
deriving Repr, Inhabited

namespace CertSet

/-- One more than the largest node the set mentions, or `size` if larger:
the universe is `0 … bound - 1`. -/
def bound (S : CertSet) : Nat :=
  let ds := S.delegations.flatMap fun d => [d.issuer, d.audience, d.subject]
  let rs := S.revocations.map (·.issuer)
  (ds ++ rs).foldl (fun b n => max b (n + 1)) S.size

/-- The set with `ds` and `rs` inserted. -/
def add (S : CertSet) (ds : List Delegation := []) (rs : List Revocation := []) : CertSet :=
  { S with delegations := S.delegations ++ ds, revocations := S.revocations ++ rs }

end CertSet

end Keyline
