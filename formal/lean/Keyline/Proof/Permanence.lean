import Keyline.Proof.Escalation

/-!
# Permanence

Merging is union, and coverage is computed in the positive graph, which
ignores revocations. So:

- `reaches_mono_at`: more delegations never shrink the positive graph;
- `covered_mono`: a revocation, once it covers a node, covers it forever, and
  more certificates only make it cover more. The exemption of an Admin
  delegation's subject depends on the delegation and the revoker alone, so no
  merge can change it. This is the frozen admin reach of
  the README's § Permanence: nothing ever un-applies a revocation.

Each compares two sets over the same universe of nodes; `Widen.lean` lifts
them to any two sets.
-/

namespace Keyline

/-- `S'` is `S` after a merge: it holds every certificate `S` held, and
possibly more. -/
structure Extends (S S' : CertSet) : Prop where
  delegations : ∀ d ∈ S.delegations, d ∈ S'.delegations
  revocations : ∀ r ∈ S.revocations, r ∈ S'.revocations

/-- Every power is at most itself. -/
theorem Power.le_refl (p : Power) : p ≤ p := Nat.le_refl _

/-- Stratum 1 only grows, over one universe: a merge never removes standing
from the positive graph. -/
theorem reaches_mono_at {S S' : CertSet} (h : Extends S S') (hb : S'.bound = S.bound) :
    Below (reaches S) (reaches S') := by
  unfold reaches
  rw [hb]
  apply level_mono _ fun _ e => e
  intro e me
  obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
  exact ⟨(d, d.power), List.mem_map_of_mem (h.delegations d md), rfl, Power.le_refl _⟩

/-- Admin is the top level, so a table at least as high keeps it. -/
theorem admin_of_below {t t' : Table} (h : Below t t') {s x : Nat}
    (ha : t.get s x = some .admin) : t'.get s x = some .admin := by
  apply height_injective
  have := h s x
  have := height_le (t'.get s x)
  rw [ha] at *
  simp only [height_some] at *
  exact Nat.le_antisymm (by assumption) (by assumption)

/-- Admin reach only grows with the positive graph. -/
theorem adminReach_mono {pos pos' : Table} (h : Below pos pos') {k x : Node}
    (hr : adminReach pos k x = true) : adminReach pos' k x = true := by
  simp only [adminReach, Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq] at *
  exact hr.imp id (admin_of_below h)

/-- Coverage only grows: more revocations, or a larger positive graph. -/
theorem covered_mono {rs rs' : List Revocation} {pos pos' : Table}
    (hr : ∀ r ∈ rs, r ∈ rs') (hp : Below pos pos') {d : Delegation} {x : Node}
    (hc : covered rs pos d x = true) : covered rs' pos' d x = true := by
  simp only [covered, List.any_eq_true, Bool.and_eq_true] at *
  obtain ⟨r, mr, ⟨he, ha⟩, ex⟩ := hc
  exact ⟨r, hr r mr, ⟨he, adminReach_mono hp ha⟩, ex⟩

/-- Revocations are permanent, over one universe. -/
theorem covered_permanent_at {S S' : CertSet} (h : Extends S S') (hb : S'.bound = S.bound)
    {d : Delegation} {x : Node} (hc : covered S.revocations (reaches S) d x = true) :
    covered S'.revocations (reaches S') d x = true :=
  covered_mono h.revocations (reaches_mono_at h hb) hc

end Keyline
