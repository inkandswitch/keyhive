import Keyline.Certificate

/-!
# The threshold form

`design/keyline/implementation.md` § The Same Program in Threshold Form,
rule for rule. A Datalog program's meaning is its least model, and an
inductive predicate is exactly the least relation closed under its
constructors, so each recursive relation is an `inductive` with one
constructor per rule. Negation refers only to relations of lower strata,
which are already defined, so every inductive is strictly positive.

A context is `Option Delegation`: `none` for `empty`, `some c` for covered
certificate `c`. Stratum 3 is the maximum threshold, stated directly.
-/

namespace Keyline

namespace Threshold

variable (S : CertSet)

/-- `node(N)`. -/
def IsNode (n : Node) : Prop := n < S.bound

/-! ## Stratum 1 -/

/-- `reaches(L, S, Aud)`: rules 2 and 3 folded together, as in the document. -/
inductive Reaches : Power → Node → Node → Prop
  | refl {l s} : IsNode S s → Reaches l s s
  | edge {c l s} :
      c ∈ S.delegations → l ≤ c.power →
      Reaches l s c.subject → Reaches l c.subject c.issuer →
      Reaches l s c.audience

/-! ## Stratum 1b -/

/-- `admin_reach(K, N) :- reaches(admin, N, K)`. -/
def AdminReach (k n : Node) : Prop := Reaches S .admin n k

/-- `covered_total(C)`: revoked by its issuer or by its audience. -/
def CoveredTotal (c : Delegation) : Prop :=
  c ∈ S.delegations ∧
    ∃ r ∈ S.revocations, r.revoke = c ∧ (r.issuer = c.issuer ∨ r.issuer = c.audience)

/-- `covered(C, N)`: revoked by a third party with `N` in its admin reach. An
Admin delegation's own subject is exempt. -/
def Covered (c : Delegation) (n : Node) : Prop :=
  c ∈ S.delegations ∧
    ∃ r ∈ S.revocations, r.revoke = c ∧ r.issuer ≠ c.issuer ∧ r.issuer ≠ c.audience ∧
      AdminReach S r.issuer n ∧ ¬(c.power = .admin ∧ n = c.subject)

/-! ## Contexts -/

abbrev Ctx := Option Delegation

/-- `ctx(X)`: the empty context, and one per covered certificate. -/
def IsCtx : Ctx → Prop
  | none => True
  | some c => ∃ n, Covered S c n

/-- `excl(X, N)`; nothing is excluded in the empty context. -/
def Excl : Ctx → Node → Prop
  | none, _ => False
  | some c, n => Covered S c n

/-- `own_ctx(C, O)`: a covered certificate's own context, else the empty one. -/
def OwnCtx (c : Delegation) : Ctx → Prop
  | none => c ∈ S.delegations ∧ ¬∃ n, Covered S c n
  | some c' => c' = c ∧ ∃ n, Covered S c n

/-! ## Stratum 2 -/

/-- `live(X, L, S, N)`: the live pass in every context. -/
inductive Live : Ctx → Power → Node → Node → Prop
  | refl {x l s} : IsCtx S x → IsNode S s → ¬Excl S x s → Live x l s s
  | edge {c x o l s} :
      c ∈ S.delegations → l ≤ c.power →
      -- feeds, in the query's context
      Live x l s c.subject → Live x l c.subject c.issuer →
      -- the hop, in its own context, rooted at its own subject
      OwnCtx S c o → Live o l c.subject c.issuer →
      ¬CoveredTotal S c → ¬Excl S x c.audience →
      Live x l s c.audience

/-! ## Stratum 3 -/

/-- `effective(S, N, L)`: the maximum threshold in the empty context. On the
diagonal it is `Admin` for every node, mentioned or not, as `effective_power`
promises; the program's `node(S)` covers only the universe. -/
def Effective (s n : Node) (l : Power) : Prop :=
  if s = n then l = .admin else Live S none l s n ∧ ∀ l', Live S none l' s n → l' ≤ l

/-- `is_live(C)`. -/
def IsLive (c : Delegation) : Prop :=
  ¬CoveredTotal S c ∧ ∃ o l, OwnCtx S c o ∧ Live S o l c.subject c.issuer

end Threshold

end Keyline
