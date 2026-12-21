import Keyline.Proof.Threshold.Level
import Keyline.Proof.Widen
import Keyline.Threshold

/-!
# Stratum 1 in both forms

The threshold form's `Reaches`, `AdminReach`, `Covered` and `CoveredTotal`
against the value form's `reaches`, `adminReach` and `covered`.

The forms split coverage differently. The value form puts every revoker's
reach into `covered`, the issuer's and the audience's included. The threshold
form takes revocation by the issuer or the audience out as `CoveredTotal`, and
keeps only third parties in `Covered`. They agree on every delegation that is
not `CoveredTotal` (`covered_iff`); one that is, is dead in both.
-/

namespace Keyline

/-- Every revoker is inside the set's universe. -/
theorem CertSet.revoker_within (S : CertSet) {r : Revocation} (m : r ∈ S.revocations) :
    r.issuer < S.bound :=
  foldl_bound_gt _ _ _ (List.mem_append_right _ (List.mem_map_of_mem m))

namespace Threshold

variable (S : CertSet)

/-- The positive graph at one threshold. -/
abbrev positive : List Edge := S.delegations.map fun d => (d, d.power)

/-- `Reaches` is `level`'s threshold reading over the positive graph. -/
theorem reaches_iff_atLeast {l : Power} {s a : Node} :
    Reaches S l s a ↔ AtLeast S.bound (positive S) (fun _ => false) l s a := by
  constructor
  · intro h
    induction h with
    | refl hs => exact .refl hs rfl
    | edge mc le _ _ ih₁ ih₂ =>
      exact .edge (e := (_, _)) (List.mem_map_of_mem mc) le rfl ih₁ ih₂
  · intro h
    induction h with
    | refl hs => exact .refl hs
    | @edge e _ me le _ _ _ ih₁ ih₂ =>
      obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
      exact .edge md le ih₁ ih₂

/-- _Stratum 1 agrees._ `Reaches` holds exactly at the thresholds the value
form's positive graph reaches. -/
theorem reaches_iff {l : Power} {s a : Nat} :
    Reaches S l s a ↔ Reaching l ((reaches S).get s a) := by
  rw [reaches_iff_atLeast]
  exact (level_iff_atLeast (reaches_within S)).symm

/-- Standing at `Admin` is standing `some .admin`: there is nothing above it. -/
theorem reaching_admin {o : Option Power} : Reaching .admin o ↔ o = some .admin := by
  constructor
  · intro h
    apply height_injective
    have := height_le o
    simp only [Reaching, Power.rank] at h
    simp only [height_some, Power.rank]
    omega
  · rintro rfl; simp [Reaching, height_some]

/-- _Admin reach agrees,_ for a revoker inside the universe. -/
theorem adminReach_iff {k x : Nat} (hk : k < S.bound) :
    AdminReach S k x ↔ adminReach (reaches S) k x = true := by
  simp only [AdminReach, adminReach, Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq]
  rw [reaches_iff, reaching_admin]
  constructor
  · exact .inr
  · rintro (rfl | h)
    · rw [(reaching_admin).mp ((reaches_iff S).mp (.refl hk))]
    · exact h

/-- What the value form's `covered` holds: some revocation of `c`, by a key with
`x` in its admin reach, that does not exempt `x`. -/
theorem covered_eq (c : Delegation) (x : Node) :
    covered S.revocations (reaches S) c x = true ↔
      ∃ r ∈ S.revocations, r.revoke = c ∧ adminReach (reaches S) r.issuer x = true ∧
        exempt c r.issuer x = false := by
  simp [covered, and_assoc]

/-- For a third party, the exemption is exactly an Admin delegation's subject. -/
theorem exempt_eq_false_iff {c : Delegation} {k x : Node} (hi : k ≠ c.issuer)
    (ha : k ≠ c.audience) : exempt c k x = false ↔ ¬(c.power = .admin ∧ x = c.subject) := by
  simp [exempt, hi, ha]

/-- _Coverage agrees_ on every delegation not revoked by its issuer or its
audience. -/
theorem covered_iff {c : Delegation} (mc : c ∈ S.delegations) (ht : ¬CoveredTotal S c)
    {x : Node} : Covered S c x ↔ covered S.revocations (reaches S) c x = true := by
  rw [covered_eq]
  constructor
  · rintro ⟨_, r, mr, e, hi, hau, ha, ex⟩
    exact ⟨r, mr, e, (adminReach_iff S (S.revoker_within mr)).mp ha,
      (exempt_eq_false_iff (e ▸ hi) (e ▸ hau)).mpr (e ▸ ex)⟩
  · rintro ⟨r, mr, e, ha, ex⟩
    have hi : r.issuer ≠ c.issuer := fun h => ht ⟨mc, r, mr, e, .inl h⟩
    have hau : r.issuer ≠ c.audience := fun h => ht ⟨mc, r, mr, e, .inr h⟩
    exact ⟨mc, r, mr, e, hi, hau, (adminReach_iff S (S.revoker_within mr)).mpr ha,
      (exempt_eq_false_iff hi hau).mp ex⟩

/-- Revocation by the audience is total in both forms. -/
theorem revokedByAudience_iff (c : Delegation) :
    S.ground.revokedByAudience c = true ↔
      ∃ r ∈ S.revocations, r.revoke = c ∧ r.issuer = c.audience := by
  simp [Ground.revokedByAudience, CertSet.ground]

end Threshold

end Keyline
