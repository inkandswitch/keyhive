import Keyline.Proof.Threshold.Stratum2

/-!
# Order independence

README (§ properties): "Justification is recomputed from the full set, so it
doesn't matter in what order a replica learned the edges. This is the CRDT
property." Here it is `order_independent`: two sets holding the same
certificates, in any order and with any repetition, give the same answers.

The value form reads its lists in order, and its fixed points iterate over
them, so it is easiest to argue through the threshold form, whose relations
read the set only through membership: transfer each relation, then cross
back with `effective_iff` and `isLive_iff`. The universes may differ; both
are widened to the larger one first.
-/

namespace Keyline

namespace Threshold

/-- Two sets holding the same certificates over the same universe. -/
structure Same (S S' : CertSet) : Prop where
  delegations : ∀ d, d ∈ S.delegations ↔ d ∈ S'.delegations
  revocations : ∀ r, r ∈ S.revocations ↔ r ∈ S'.revocations
  bound : S.bound = S'.bound

section
variable {S S' : CertSet} (h : Same S S')
include h

/-- Stratum 1 reads the set only through membership. -/
theorem Same.reaches {l : Power} {s a : Node} (r : Reaches S l s a) : Reaches S' l s a := by
  induction r with
  | refl hs => exact .refl (by simpa [IsNode, h.bound] using hs)
  | edge mc le _ _ ih₁ ih₂ => exact .edge ((h.delegations _).mp mc) le ih₁ ih₂

/-- So does admin reach. -/
theorem Same.adminReach {k n : Node} (r : AdminReach S k n) : AdminReach S' k n := h.reaches r

/-- So does revocation by a party. -/
theorem Same.coveredTotal {c : Delegation} (t : CoveredTotal S c) : CoveredTotal S' c := by
  obtain ⟨mc, r, mr, e, p⟩ := t
  exact ⟨(h.delegations _).mp mc, r, (h.revocations _).mp mr, e, p⟩

/-- So does third-party coverage. -/
theorem Same.covered {c : Delegation} {n : Node} (t : Covered S c n) : Covered S' c n := by
  obtain ⟨mc, r, mr, e, i, a, ar, ex⟩ := t
  exact ⟨(h.delegations _).mp mc, r, (h.revocations _).mp mr, e, i, a, h.adminReach ar, ex⟩

end

/-- Holding the same certificates is symmetric. -/
theorem Same.symm {S S' : CertSet} (h : Same S S') : Same S' S :=
  ⟨fun d => (h.delegations d).symm, fun r => (h.revocations r).symm, h.bound.symm⟩

section
variable {S S' : CertSet} (h : Same S S')
include h

/-- The same contexts exist. -/
theorem Same.isCtx {x : Ctx} (c : IsCtx S x) : IsCtx S' x := by
  cases x with
  | none => trivial
  | some c' => obtain ⟨n, hn⟩ := c; exact ⟨n, h.covered hn⟩

/-- Each context excludes the same nodes. -/
theorem Same.excl_iff {x : Ctx} {n : Node} : Excl S x n ↔ Excl S' x n := by
  cases x with
  | none => exact Iff.rfl
  | some c => exact ⟨h.covered, h.symm.covered⟩

/-- Each delegation has the same own context. -/
theorem Same.ownCtx {c : Delegation} {o : Ctx} (oc : OwnCtx S c o) : OwnCtx S' c o := by
  cases o with
  | none =>
    exact ⟨(h.delegations _).mp oc.1, fun ⟨n, hn⟩ => oc.2 ⟨n, h.symm.covered hn⟩⟩
  | some c' =>
    obtain ⟨rfl, n, hn⟩ := oc
    exact ⟨rfl, n, h.covered hn⟩

/-- The live pass reads the set only through membership. -/
theorem Same.live {x : Ctx} {l : Power} {s a : Node} (lv : Live S x l s a) : Live S' x l s a := by
  induction lv with
  | refl hx hs he =>
    exact .refl (h.isCtx hx) (by simpa [IsNode, h.bound] using hs) (fun e => he (h.excl_iff.mpr e))
  | edge mc le _ _ oc _ nt ea ih₁ ih₂ ih₃ =>
    exact .edge ((h.delegations _).mp mc) le ih₁ ih₂ (h.ownCtx oc) ih₃
      (fun t => nt (h.symm.coveredTotal t)) (fun e => ea (h.excl_iff.mpr e))

/-- So does effective power. -/
theorem Same.effective {s n : Node} {l : Power} (e : Effective S s n l) : Effective S' s n l := by
  unfold Effective at *
  split
  · simp_all
  · next ne =>
    simp only [ne, ↓reduceIte] at e
    exact ⟨h.live e.1, fun l' lv => e.2 l' (h.symm.live lv)⟩

/-- So does liveness. -/
theorem Same.isLive {c : Delegation} (lv : IsLive S c) : IsLive S' c := by
  obtain ⟨nt, o, l, oc, hop⟩ := lv
  exact ⟨fun t => nt (h.symm.coveredTotal t), o, l, h.ownCtx oc, h.live hop⟩

end

end Threshold

/-- Two levels are equal when they hold the same powers. -/
theorem option_ext {a b : Option Power} (h : ∀ l, a = some l ↔ b = some l) : a = b := by
  cases a with
  | none => cases b with
    | none => rfl
    | some q => exact absurd ((h q).mpr rfl) (by simp)
  | some p => exact ((h p).mp rfl).symm

/-- _Order independence._ Two sets holding the same certificates, in any order
and with any repetition, give the same powers and the same live set. -/
theorem order_independent {S S' : CertSet}
    (hd : ∀ d, d ∈ S.delegations ↔ d ∈ S'.delegations)
    (hr : ∀ r, r ∈ S.revocations ↔ r ∈ S'.revocations) :
    (∀ s a, (evaluate S).power s a = (evaluate S').power s a) ∧
      ∀ c, (evaluate S).isLive c = (evaluate S').isLive c := by
  let N := max S.bound S'.bound
  have hS : S.bound ≤ N := Nat.le_max_left _ _
  have hS' : S'.bound ≤ N := Nat.le_max_right _ _
  have same : Threshold.Same (S.widen N) (S'.widen N) :=
    ⟨hd, hr, by rw [S.bound_widen hS, S'.bound_widen hS']⟩
  refine ⟨fun s a => ?_, fun c => ?_⟩
  · rw [← evaluate_widen S hS, ← evaluate_widen S' hS']
    apply option_ext
    intro l
    rw [← Threshold.effective_iff, ← Threshold.effective_iff]
    exact ⟨same.effective, same.symm.effective⟩
  · have live : ∀ T : CertSet, T.bound ≤ N → (evaluate T).isLive c = (evaluate (T.widen N)).isLive c :=
      fun T hT => by simp only [Evaluation.isLive, evaluate_widen_live T hT]
    rw [live S hS, live S' hS']
    apply Bool.eq_iff_iff.mpr
    rw [← Threshold.isLive_iff, ← Threshold.isLive_iff]
    exact ⟨same.isLive, same.symm.isLive⟩

end Keyline
