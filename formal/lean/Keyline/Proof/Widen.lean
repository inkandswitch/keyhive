import Keyline.Proof.DenyOnly
import Keyline.Proof.Universe

/-!
# Any two sets

`evaluate S` computes over the universe `0 … S.bound - 1`. Widening it, by
raising `size`, changes no answer (`evaluate_widen`). So two sets of
different sizes can be compared in the larger universe, and the merge
theorems hold for any two sets:

- `reaches_mono`: a merge never removes standing from the positive graph;
- `covered_permanent`: whatever a revocation covers, it still covers after
  any merge;
- `deny_only_live` and `deny_only`: adding revocations, and nothing else,
  never revives a delegation or raises anyone's power.
-/

namespace Keyline

/-! ## The bound -/

/-- The fold that computes `bound` never drops below its start. -/
theorem foldl_bound_ge_init : ∀ (L : List Nat) (b : Nat),
    b ≤ L.foldl (fun b n => max b (n + 1)) b
  | [], _ => Nat.le_refl _
  | x :: L, b => Nat.le_trans (Nat.le_max_left b (x + 1)) (foldl_bound_ge_init L _)

/-- The fold is past every node it reads. -/
theorem foldl_bound_gt : ∀ (L : List Nat) (b : Nat), ∀ x ∈ L,
    x < L.foldl (fun b n => max b (n + 1)) b
  | [], _, _, m => absurd m List.not_mem_nil
  | y :: L, b, x, m => by
    simp only [List.foldl_cons]
    cases List.mem_cons.mp m with
    | inl e =>
      subst e
      have := foldl_bound_ge_init L (max b (x + 1))
      omega
    | inr m => exact foldl_bound_gt L _ x m

/-- The fold stops at any bound on its start and its nodes. -/
theorem foldl_bound_le (N : Nat) : ∀ (L : List Nat) (b : Nat), b ≤ N → (∀ x ∈ L, x < N) →
    L.foldl (fun b n => max b (n + 1)) b ≤ N
  | [], _, hb, _ => hb
  | x :: L, b, hb, hL => by
    simp only [List.foldl_cons]
    have := hL x List.mem_cons_self
    exact foldl_bound_le N L _ (by omega) fun y m => hL y (List.mem_cons_of_mem _ m)

/-- Every node a delegation of the set mentions is inside its universe. -/
theorem CertSet.delegation_within (S : CertSet) {d : Delegation} (m : d ∈ S.delegations) :
    d.issuer < S.bound ∧ d.audience < S.bound ∧ d.subject < S.bound := by
  have mem : ∀ x ∈ [d.issuer, d.audience, d.subject], x < S.bound := fun x mx =>
    foldl_bound_gt _ _ x
      (List.mem_append_left _ (List.mem_flatMap.mpr ⟨d, m, mx⟩))
  exact ⟨mem _ (by simp), mem _ (by simp), mem _ (by simp)⟩

/-- `S` over the universe `0 … k - 1`, or its own if that is larger. -/
def CertSet.widen (S : CertSet) (k : Nat) : CertSet := { S with size := k }

/-- Widening to `k` past the set's own universe makes the universe `k`. -/
theorem CertSet.bound_widen (S : CertSet) {k : Nat} (hk : S.bound ≤ k) :
    (S.widen k).bound = k := by
  apply Nat.le_antisymm
  · apply foldl_bound_le k _ _ (Nat.le_refl _)
    intro x mx
    exact Nat.lt_of_lt_of_le (foldl_bound_gt _ S.size x mx) hk
  · exact foldl_bound_ge_init _ _

/-! ## Stratum 1 -/

/-- The positive graph's edges lie inside the set's universe. -/
theorem reaches_within (S : CertSet) :
    EdgesWithin S.bound (S.delegations.map fun d => (d, d.power)) := by
  intro e me
  obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
  exact S.delegation_within md


section
variable (S : CertSet) {k : Nat} (hk : S.bound ≤ k)
include hk

/-- Widening leaves the positive graph unchanged inside. -/
theorem reaches_widen {s x : Nat} (hs : s < S.bound) (hx : x < S.bound) :
    (reaches (S.widen k)).get s x = (reaches S).get s x := by
  simp only [reaches, S.bound_widen hk]
  exact level_widen hk (reaches_within S) hs hx

/-- Widening adds nothing to the positive graph off the diagonal. -/
theorem reaches_widen_off {s x : Nat} (ne : s ≠ x) (out : S.bound ≤ s ∨ S.bound ≤ x) :
    (reaches (S.widen k)).get s x = none := by
  simp only [reaches, S.bound_widen hk]
  exact level_widen_off hk (reaches_within S) ne out

/-- Admin reach does not see the universe. -/
theorem adminReach_widen (k' x : Nat) :
    adminReach (reaches (S.widen k)) k' x = adminReach (reaches S) k' x := by
  simp only [adminReach]
  by_cases e : x = k'
  · simp [e]
  · by_cases h : x < S.bound ∧ k' < S.bound
    · rw [reaches_widen S hk h.1 h.2]
    · have out : S.bound ≤ x ∨ S.bound ≤ k' := by omega
      rw [reaches_widen_off S hk e out]
      simp only [reaches] at *
      rw [level_out out]

/-- Coverage does not see the universe. -/
theorem covered_widen (rs : List Revocation) :
    covered rs (reaches (S.widen k)) = covered rs (reaches S) := by
  funext h x
  simp only [covered, adminReach_widen S hk]

end

/-! ## Stratum 2 -/

/-- Iterating two functions that agree wherever an invariant holds gives one
result. -/
theorem iterate_congr {α : Type} [BEq α] (f f' : α → α) (P : α → Prop)
    (step : ∀ y, P y → P (f y)) (agree : ∀ y, P y → f y = f' y) :
    ∀ fuel x, P x → iterate f fuel x = iterate f' fuel x
  | 0, _, _ => rfl
  | fuel + 1, x, hx => by
    simp only [iterate]
    rw [← agree x hx]
    cases h : (f x == x) <;> simp only [Bool.false_eq_true, ↓reduceIte]
    exact iterate_congr f f' P step agree fuel _ (step x hx)

/-- Widening keeps the delegations. -/
theorem CertSet.widen_delegations (S : CertSet) (k : Nat) :
    (S.widen k).delegations = S.delegations := rfl

section
variable (S : CertSet) {k : Nat} (hk : S.bound ≤ k)
include hk

/-- Grounding does not see the universe, for edges and a delegation inside it. -/
theorem grounded_widen {E : List Edge} (hE : EdgesWithin S.bound E) {h : Delegation}
    (hh : h ∈ S.delegations) :
    (S.widen k).ground.grounded E h = S.ground.grounded E h := by
  have := S.delegation_within hh
  simp only [Ground.grounded, CertSet.ground, S.bound_widen hk]
  rw [show (S.widen k).revocations = S.revocations from rfl, covered_widen S hk]
  exact level_widen hk hE this.2.2 this.1

omit hk in
/-- Edges over delegations of the set lie inside its universe. -/
theorem within_of_subset {E : List Edge} (hE : ∀ e ∈ E, e.1 ∈ S.delegations) :
    EdgesWithin S.bound E :=
  fun e me => S.delegation_within (hE e me)

omit hk in
/-- The delegations evaluation reads are the set's own. -/
theorem mem_of_eraseDups {d : Delegation} (m : d ∈ S.delegations.eraseDups) :
    d ∈ S.delegations :=
  List.mem_eraseDups.mp m

/-- The live set does not see the universe. -/
theorem live_widen :
    (S.widen k).ground.live S.delegations.eraseDups = S.ground.live S.delegations.eraseDups := by
  apply iterate_congr _ _ (fun L => ∀ d ∈ L, d ∈ S.delegations)
  · intro L _ d md
    exact mem_of_eraseDups S (List.mem_filter.mp md).1
  · intro L hL
    apply List.filter_congr
    intro h mh
    rw [grounded_widen S hk (within_of_subset S fun e me => by
      obtain ⟨d, md, rfl⟩ := List.mem_map.mp me; exact hL d md) (mem_of_eraseDups S mh)]
    rfl
  · exact fun _ m => absurd m List.not_mem_nil

/-- The caps do not see the universe. -/
theorem caps_widen (live : List Delegation) :
    (S.widen k).ground.caps S.delegations.eraseDups live =
      S.ground.caps S.delegations.eraseDups live := by
  apply iterate_congr _ _ (fun cs => ∀ e ∈ cs, e.1 ∈ S.delegations)
  · intro cs hc e me
    rw [Ground.capStep_eq] at me
    obtain ⟨e', me', rfl⟩ := List.mem_map.mp me
    exact hc e' me'
  · intro cs hc
    rw [Ground.capStep_eq, Ground.capStep_eq]
    apply List.map_congr_left
    intro e me
    simp only [Ground.capRaise]
    rw [grounded_widen S hk (within_of_subset S fun e' me' => by
      obtain ⟨⟨d, c⟩, mc, rfl⟩ := List.mem_map.mp me'
      exact hc (d, c) (List.mem_filter.mp mc).1) (hc e me)]
  · intro e me
    obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
    exact mem_of_eraseDups S md

/-- _The universe does not change the live set._ -/
theorem evaluate_widen_live : (evaluate (S.widen k)).live = (evaluate S).live := by
  rw [evaluate_live, evaluate_live, S.widen_delegations]
  exact live_widen S hk

/-- _The universe does not change any power._ -/
theorem evaluate_widen (s a : Nat) :
    (evaluate (S.widen k)).power s a = (evaluate S).power s a := by
  simp only [Evaluation.power]
  split
  · rfl
  · next ne =>
    rw [evaluate_levels', evaluate_levels', S.widen_delegations, live_widen S hk, caps_widen S hk]
    rw [show (S.widen k).ground.n = k from S.bound_widen hk, show S.ground.n = S.bound from rfl]
    have hE : EdgesWithin S.bound (clamped (S.ground.live S.delegations.eraseDups)
        (S.ground.caps S.delegations.eraseDups (S.ground.live S.delegations.eraseDups))) :=
      within_of_subset S fun e me => by
        obtain ⟨⟨d, c⟩, mc, rfl⟩ := List.mem_map.mp me
        have keys := S.ground.caps_keys S.delegations.eraseDups (S.ground.live S.delegations.eraseDups)
        have : d ∈ S.delegations.eraseDups := by
          rw [← keys]; exact List.mem_map_of_mem (f := Prod.fst) (List.mem_filter.mp mc).1
        exact mem_of_eraseDups S this
    by_cases h : s < S.bound ∧ a < S.bound
    · exact level_widen hk hE h.1 h.2
    · have out : S.bound ≤ s ∨ S.bound ≤ a := by omega
      rw [level_widen_off hk hE ne out, level_out out]

end

/-! ## Merges of any two sets -/

section
variable {S S' : CertSet}

/-- The common universe holds the first set's. -/
private theorem left_le : S.bound ≤ max S.bound S'.bound := Nat.le_max_left _ _
/-- The common universe holds the second set's. -/
private theorem right_le : S'.bound ≤ max S.bound S'.bound := Nat.le_max_right _ _

/-- Both sets widened to one universe that holds them. -/
private theorem widened_bounds :
    (S'.widen (max S.bound S'.bound)).bound = (S.widen (max S.bound S'.bound)).bound := by
  rw [S.bound_widen left_le, S'.bound_widen right_le]

/-- _Stratum 1 only grows._ A merge never removes standing from the positive
graph. (The diagonal is every node over itself, whatever the set.) -/
theorem reaches_mono (h : Extends S S') {s a : Nat} (ne : s ≠ a) :
    height ((reaches S).get s a) ≤ height ((reaches S').get s a) := by
  have below := reaches_mono_at (S := S.widen (max S.bound S'.bound))
    (S' := S'.widen (max S.bound S'.bound)) ⟨h.delegations, h.revocations⟩ widened_bounds s a
  have narrow : height ((reaches S).get s a) ≤
      height ((reaches (S.widen (max S.bound S'.bound))).get s a) := by
    by_cases hin : s < S.bound ∧ a < S.bound
    · rw [reaches_widen S left_le hin.1 hin.2]; exact Nat.le_refl _
    · simp only [reaches] at *
      rw [level_out (by omega)]; exact Nat.zero_le _
  have wide : (reaches (S'.widen (max S.bound S'.bound))).get s a = (reaches S').get s a := by
    by_cases hin : s < S'.bound ∧ a < S'.bound
    · exact reaches_widen S' right_le hin.1 hin.2
    · have out : S'.bound ≤ s ∨ S'.bound ≤ a := by omega
      rw [reaches_widen_off S' right_le ne out]
      simp only [reaches]
      rw [level_out out]
  rw [← wide]
  exact Nat.le_trans narrow below

/-- _Revocations are permanent._ Whatever a revocation covers in a set, it
still covers after any merge. -/
theorem covered_permanent (h : Extends S S') {d : Delegation} {x : Node}
    (hc : covered S.revocations (reaches S) d x = true) :
    covered S'.revocations (reaches S') d x = true := by
  rw [← covered_widen S' right_le]
  rw [← covered_widen S left_le] at hc
  exact covered_permanent_at (S := S.widen (max S.bound S'.bound))
    (S' := S'.widen (max S.bound S'.bound)) ⟨h.delegations, h.revocations⟩ widened_bounds hc

/-- _Revocation never revives._ Adding revocations, and nothing else, leaves
no delegation live that was not live before. -/
theorem deny_only_live (h : MoreRevocations S S') {d : Delegation}
    (hd : (evaluate S').isLive d = true) : (evaluate S).isLive d = true := by
  simp only [Evaluation.isLive] at *
  rw [← evaluate_widen_live S left_le]
  rw [← evaluate_widen_live S' right_le] at hd
  exact deny_only_live_at (S := S.widen (max S.bound S'.bound))
    (S' := S'.widen (max S.bound S'.bound)) ⟨h.delegations, h.revocations⟩ widened_bounds hd

/-- _Revocation is deny-only._ Adding revocations, and nothing else, never
raises anyone's power over anything: restoring access always takes a new
delegation. -/
theorem deny_only (h : MoreRevocations S S') (s a : Nat) :
    height ((evaluate S').power s a) ≤ height ((evaluate S).power s a) := by
  rw [← evaluate_widen S' right_le s a, ← evaluate_widen S left_le s a]
  exact deny_only_at (S := S.widen (max S.bound S'.bound))
    (S' := S'.widen (max S.bound S'.bound)) ⟨h.delegations, h.revocations⟩ widened_bounds s a

end

end Keyline
