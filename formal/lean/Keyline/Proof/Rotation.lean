import Keyline.Proof.Seniority

/-!
# Rotation

The README's claim (§ The Ex-Admin Sharp Edge): "A fresh node post-dates the
ex-admin on every graph; no fact will ever put it in his admin reach.
Rotation escapes him for good, … provided the rotated role held at most Edit
over every subject it was supplied into."

An ex-admin `k` of a role `m` keeps Admin over whatever `m` stood Admin over:
reach is frozen, not lost. If every Admin route to `k` runs through `m` (`Cut`,
which one `level` pass with `m` excluded decides), then `k`'s admin reach is
`k` itself and `m`'s (`Cut.within`). So `k`'s revocation of a delegation whose
routes run clear of `m`'s reach and of `k`, but for an exempt subject, is
inert (`rotation_escapes_frozen_reach`): a successor role, supplied by a route
that avoids the old one, is out of `k`'s reach.

The proviso is the subject. A subject that `m` held at most Edit over is
outside `k`'s reach (`below_admin_stays_out_of_reach`). One that `m` held
Admin over is in the reach of every admin `m` ever had
(`admin_subject_is_in_reach`), and reach only grows, so no rotation takes it
out: every delegation about it below Admin stays revocable by them.
-/

namespace Keyline

section
variable (S : CertSet) (k m : Node)

/-- `k`'s admin reach is `k` itself and `m`'s. -/
def ReachWithin : Prop :=
  ∀ x, adminReach (reaches S) k x = true → x = k ∨ adminReach (reaches S) m x = true

/-- Every Admin route to `k` runs through `m`: with `m` excluded, `k` stands
at `Admin` over nothing but itself. -/
def Cut : Prop :=
  ∀ x, x ≠ k →
    (level S.bound (S.delegations.map fun d => (d, d.power)) fun y => y == m).get x k ≠
      some .admin

/-- `Cut`, checked over the universe. -/
def cutCheck : Bool :=
  (List.range S.bound).all fun x =>
    x == k ||
      (level S.bound (S.delegations.map fun d => (d, d.power)) fun y => y == m).get x k !=
        some .admin

end

variable {S : CertSet} {k m : Node}

/-- `cutCheck` decides `Cut`. -/
theorem cut_of_check (c : cutCheck S k m = true) : Cut S k m := by
  intro x xk
  by_cases hx : x < S.bound
  · simpa [xk] using List.all_eq_true.mp c x (List.mem_range.mpr hx)
  · rw [level_out (.inl (Nat.le_of_not_lt hx))]; simp

/-- _The cut lemma._ If every Admin route to `k` runs through `m`, everything
`k` stands Admin over, `m` does too. -/
theorem Cut.within (cut : Cut S k m) : ReachWithin S k m := by
  intro x ar
  by_cases xk : x = k
  · exact .inl xk
  right
  have hx : (reaches S).get x k = some .admin := by simpa [adminReach, xk] using ar
  have d : AtLeast S.bound (S.delegations.map fun d => (d, d.power)) (fun _ => false) .admin
      x k := atLeast_of_level (Threshold.reaching_admin.mpr hx)
  have t : Through S.bound (S.delegations.map fun d => (d, d.power)) (fun _ => false) .admin
      m x k := by
    refine Classical.byContradiction fun nt => ?_
    have d' := d.swap_route (ex' := fun y => y == m) fun y ty => by
      by_cases ym : y = m
      · exact absurd (ym ▸ ty) nt
      · simp [ym]
    exact cut x xk (Threshold.reaching_admin.mp (level_of_atLeast (reaches_within S) d'))
  have : (reaches S).get x m = some .admin :=
    Threshold.reaching_admin.mp (level_of_atLeast (reaches_within S) t.stands)
  simp [adminReach, this]

/-- _Rotation escapes an ex-admin._ If `k`'s admin reach is `k` and `m`'s, and
no node of those lies on a route for `h`, but for an exempt subject, then
`k`'s revocation of `h` changes no live set and no power. -/
theorem rotation_escapes_frozen_reach {h : Delegation} (mh : h ∈ S.delegations)
    (ka : k ≠ h.audience) (within : ReachWithin S k m)
    (clear : ∀ x, (x = k ∨ adminReach (reaches S) m x = true) → exempt h k x = false →
      ¬Through S.bound (liveWithout S h) (fun _ => false) .relay x h.subject h.issuer) :
    (evaluate (revoked S h k)).live = (evaluate S).live ∧
      ∀ s a, (evaluate (revoked S h k)).power s a = (evaluate S).power s a :=
  revocation_off_route_is_inert mh ka fun x ar ex => clear x (within x ar) ex

/-- _The proviso, kept._ A subject the role held at most Edit over, and that
is neither the ex-admin nor the role, is outside the ex-admin's reach. -/
theorem below_admin_stays_out_of_reach (within : ReachWithin S k m) {s : Node}
    (sk : s ≠ k) (sm : s ≠ m) (edit : (reaches S).get s m ≠ some .admin) :
    adminReach (reaches S) k s = false := by
  cases ar : adminReach (reaches S) k s
  · rfl
  · rcases within s ar with e | ar
    · exact absurd e sk
    · simp [adminReach, sm, edit] at ar

/-- _The proviso, broken._ A subject the role held Admin over is in the reach
of everyone who held Admin over the role. -/
theorem admin_subject_is_in_reach {s : Node} (sm : (reaches S).get s m = some .admin)
    (mk : (reaches S).get m k = some .admin) : adminReach (reaches S) k s = true := by
  have d₁ : AtLeast S.bound (S.delegations.map fun d => (d, d.power)) (fun _ => false) .admin
      s m := atLeast_of_level (Threshold.reaching_admin.mpr sm)
  have d₂ : AtLeast S.bound (S.delegations.map fun d => (d, d.power)) (fun _ => false) .admin
      m k := atLeast_of_level (Threshold.reaching_admin.mpr mk)
  have : (reaches S).get s k = some .admin :=
    Threshold.reaching_admin.mp (level_of_atLeast (reaches_within S) (d₁.trans d₂))
  simp [adminReach, this]

end Keyline
