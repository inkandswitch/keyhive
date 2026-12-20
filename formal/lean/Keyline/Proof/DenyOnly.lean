import Keyline.Proof.Evaluate
import Keyline.Proof.Permanence

/-!
# Revocation is deny-only

Adding revocations, and nothing else, never revives a delegation and never
raises anyone's power. Every access-restoring change therefore needs a new
delegation: a fresh signature, never message scheduling alone (README,
§ The Effect is Scoped; the Validity is Not).

The argument follows the strata. Stratum 1 ignores revocations, so it is
unchanged. Coverage only grows (`covered_mono`), so every exclusion set is at
least as large. Each pass of stratum 2 is then a least fixed point of a
pointwise lower operator, so it is lower: first the live set, then the caps,
then the levels.
-/

namespace Keyline

/-- `S'` is `S` after a merge that brought only revocations: the same
delegations, and every revocation `S` held, possibly more. -/
structure MoreRevocations (S S' : CertSet) : Prop where
  delegations : S'.delegations = S.delegations
  revocations : ∀ r ∈ S.revocations, r ∈ S'.revocations

/-- `g'` reads the same universe and positive graph as `g`, and more
revocations. -/
structure Ground.Stricter (g g' : Ground) : Prop where
  n : g'.n = g.n
  pos : g'.pos = g.pos
  revocations : ∀ r ∈ g.revocations, r ∈ g'.revocations

/-- A ground is as strict as itself. -/
theorem Ground.Stricter.refl (g : Ground) : g.Stricter g := ⟨rfl, rfl, fun _ m => m⟩

/-- More revocations of a set, over one universe, are a stricter ground:
stratum 1 is unchanged. -/
theorem MoreRevocations.ground {S S' : CertSet} (h : MoreRevocations S S')
    (hb : S'.bound = S.bound) : S.ground.Stricter S'.ground where
  n := hb
  pos := by simp only [CertSet.ground, reaches, hb, h.delegations]
  revocations := h.revocations

/-! ## Lists in step -/

/-- `R` relates two lists of one length, entry by entry. -/
inductive Entrywise {α β : Type} (R : α → β → Prop) : List α → List β → Prop
  | nil : Entrywise R [] []
  | cons {a b l₁ l₂} : R a b → Entrywise R l₁ l₂ → Entrywise R (a :: l₁) (b :: l₂)

/-- A relation holding entrywise survives mapping both sides. -/
theorem forall₂_map {α β : Type} {R : α → β → Prop} {f : α → α} {g : β → β}
    (h : ∀ a b, R a b → R (f a) (g b)) :
    ∀ {l₁ : List α} {l₂ : List β}, Entrywise R l₁ l₂ → Entrywise R (l₁.map f) (l₂.map g)
  | _, _, .nil => .nil
  | _, _, .cons r rs => .cons (h _ _ r) (forall₂_map h rs)

/-- An entry of the left list has a partner in the right one. -/
theorem forall₂_partner {α β : Type} {R : α → β → Prop} {a : α} :
    ∀ {l₁ : List α} {l₂ : List β}, Entrywise R l₁ l₂ → a ∈ l₁ → ∃ b ∈ l₂, R a b
  | _, _, .nil, m => absurd m List.not_mem_nil
  | _, _, .cons (b := b) r rs, m => by
    cases List.mem_cons.mp m with
    | inl e => exact ⟨b, List.mem_cons_self, e ▸ r⟩
    | inr m => obtain ⟨b', m', r'⟩ := forall₂_partner rs m; exact ⟨b', List.mem_cons_of_mem _ m', r'⟩

/-- One cap list is entrywise below another over the same delegations. -/
def CapsBelow (a b : Delegation × Power) : Prop := a.1 = b.1 ∧ a.2 ≤ b.2

/-- `Relay` everywhere is below any caps over the same delegations: the
starting point of the cap pass. -/
theorem relay_below :
    ∀ (ds : List Delegation) (cs : List (Delegation × Power)), cs.map Prod.fst = ds →
      Entrywise CapsBelow (ds.map fun d => (d, .relay)) cs
  | [], [], _ => .nil
  | [], _ :: _, h => by simp at h
  | _ :: _, [], h => by simp at h
  | d :: ds, c :: cs, h => by
    simp only [List.map_cons, List.cons.injEq] at h
    exact .cons ⟨h.1.symm, Nat.zero_le _⟩ (relay_below ds cs h.2)

/-- The caps are keyed by the delegations, in order. -/
theorem Ground.caps_keys (g : Ground) (dels live : List Delegation) :
    (g.caps dels live).map Prod.fst = dels := by
  refine iterate_invariant _ (fun cs : List (Delegation × Power) => cs.map Prod.fst = dels)
    (fun cs h => ?_) _ _ (by simp [Function.comp_def])
  rw [Ground.capStep_eq, List.map_map, ← h]
  exact List.map_congr_left fun e _ => (g.capRaise_rises live cs e).1

/-- Lower caps over fewer live delegations clamp to dominated edges. -/
theorem clamped_dominated {live live' : List Delegation}
    (hl : ∀ d, live'.contains d = true → live.contains d = true)
    {cs cs' : List (Delegation × Power)} (h : Entrywise CapsBelow cs' cs) :
    Dominated (clamped live' cs') (clamped live cs) := by
  intro e me
  obtain ⟨⟨d, c⟩, mc, rfl⟩ := List.mem_map.mp me
  obtain ⟨mc, lc⟩ := List.mem_filter.mp mc
  obtain ⟨⟨d₀, c₀⟩, m₀, k, le⟩ := forall₂_partner h mc
  cases k
  change c ≤ c₀ at le
  refine ⟨(d, min c₀ d.power),
    List.mem_map.mpr ⟨(d, c₀), List.mem_filter.mpr ⟨m₀, hl d lc⟩, rfl⟩, rfl, ?_⟩
  rw [Power.le_iff] at le ⊢
  rw [Power.rank_min, Power.rank_min]
  omega

namespace Ground

variable {g g' : Ground} (hg : g.Stricter g')
include hg

/-- An audience revocation of `h` is still there with more revocations. -/
theorem revokedByAudience_mono {h : Delegation} (r : g.revokedByAudience h = true) :
    g'.revokedByAudience h = true := by
  simp only [revokedByAudience, List.any_eq_true] at *
  obtain ⟨x, m, e⟩ := r
  exact ⟨x, hg.revocations x m, e⟩

/-- More revocations exclude at least as much in every context. -/
theorem covered_fewer (h : Delegation) :
    Fewer (covered g.revocations g.pos h) (covered g'.revocations g'.pos h) :=
  fun _ c => covered_mono hg.revocations (hg.pos ▸ Below.refl _) c

/-- An issuer's grounded level is lower with more revocations and fewer or
lower edges. -/
theorem grounded_mono {E E' : List Edge} (hE : Dominated E E') (h : Delegation) :
    height (g'.grounded E h) ≤ height (g.grounded E' h) := by
  simp only [grounded, hg.n]
  exact level_mono hE (covered_fewer hg h) _ _

/-- One live step with more revocations, from inside the live set without
them, stays inside it. -/
theorem liveStep_within (dels : List Delegation) {L : List Delegation}
    (hL : ∀ h ∈ L, h ∈ g.live dels) {h : Delegation} (mh : h ∈ g'.liveStep dels L) :
    h ∈ g.live dels := by
  obtain ⟨md, hp⟩ := List.mem_filter.mp mh
  simp only [Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true] at hp
  rcases hp with c | ⟨nr, gs⟩
  · exact hL h (List.contains_iff_mem.mp c)
  · rw [← g.live_fixed dels]
    apply List.mem_filter.mpr ⟨md, ?_⟩
    simp only [Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true]
    refine .inr ⟨?_, ?_⟩
    · cases r : g.revokedByAudience h
      · rfl
      · rw [revokedByAudience_mono hg r] at nr; cases nr
    · have hE : Dominated (L.map fun d => (d, d.power)) ((g.live dels).map fun d => (d, d.power)) := by
        intro e me
        obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
        exact ⟨(d, d.power), List.mem_map_of_mem (hL d md), rfl, Power.le_refl _⟩
      have := grounded_mono hg hE h
      revert this gs
      cases g'.grounded _ h <;> cases g.grounded _ h <;> simp [height]

/-- _More revocations never revive._ Every delegation live with more
revocations was live without them. -/
theorem live_antitone (dels : List Delegation) {h : Delegation} (m : h ∈ g'.live dels) :
    h ∈ g.live dels :=
  iterate_invariant (g'.liveStep dels) (fun L => ∀ h ∈ L, h ∈ g.live dels)
    (fun _ hL _ mh => liveStep_within hg dels hL mh) _ _
    (fun _ m => absurd m List.not_mem_nil) h m

/-- More revocations never raise a cap. -/
theorem caps_antitone (dels : List Delegation) :
    Entrywise CapsBelow (g'.caps dels (g'.live dels)) (g.caps dels (g.live dels)) := by
  have hl : ∀ d, (g'.live dels).contains d = true → (g.live dels).contains d = true :=
    fun d c => List.contains_iff_mem.mpr (live_antitone hg dels (List.contains_iff_mem.mp c))
  refine iterate_invariant (g'.capStep (g'.live dels))
    (fun cs => Entrywise CapsBelow cs (g.caps dels (g.live dels))) (fun cs below => ?_) _ _
    (relay_below _ _ (g.caps_keys _ _))
  have fixed := g.caps_fixed dels (g.live dels)
  rw [← fixed, capStep_eq, capStep_eq]
  apply forall₂_map _ below
  rintro ⟨d, c'⟩ ⟨d₀, c⟩ ⟨k, le⟩
  cases k
  change c' ≤ c at le
  refine ⟨rfl, ?_⟩
  have lower := grounded_mono hg (clamped_dominated hl below) d
  simp only [capRaise]
  by_cases lc : (g'.live dels).contains d = true
  · simp only [lc, hl d lc, ↓reduceIte]
    revert lower
    generalize g'.grounded (clamped (g'.live dels) cs) d = a
    generalize g.grounded (clamped (g.live dels) (g.caps dels (g.live dels))) d = b
    rw [Power.le_iff] at le
    cases a <;> cases b <;> intro lower <;> simp only [height] at lower <;> dsimp only
    · exact le
    · rw [Power.le_iff, Power.rank_max]; omega
    · omega
    · rw [Power.le_iff, Power.rank_max, Power.rank_max, Power.rank_min, Power.rank_min]; omega
  · simp only [lc, Bool.false_eq_true, ↓reduceIte]
    exact Power.le_trans le (g.capRaise_rises _ _ (d, c)).2

end Ground

/-- The live set, as `evaluate` computes it. -/
theorem evaluate_live (S : CertSet) :
    (evaluate S).live = S.ground.live S.delegations.eraseDups := rfl

/-- The live levels, as `evaluate` computes them. -/
theorem evaluate_levels' (S : CertSet) :
    (evaluate S).levels =
      level S.ground.n
        (clamped (S.ground.live S.delegations.eraseDups)
          (S.ground.caps S.delegations.eraseDups (S.ground.live S.delegations.eraseDups)))
        fun _ => false := rfl

/-- Revocation never revives, over one universe. -/
theorem deny_only_live_at {S S' : CertSet} (h : MoreRevocations S S') (hb : S'.bound = S.bound)
    {d : Delegation} (hd : (evaluate S').isLive d = true) : (evaluate S).isLive d = true := by
  simp only [Evaluation.isLive, evaluate_live, h.delegations] at *
  exact List.contains_iff_mem.mpr (Ground.live_antitone (h.ground hb) _ (List.contains_iff_mem.mp hd))

/-- Revocation is deny-only, over one universe. -/
theorem deny_only_at {S S' : CertSet} (h : MoreRevocations S S') (hb : S'.bound = S.bound)
    (s a : Node) :
    height ((evaluate S').power s a) ≤ height ((evaluate S).power s a) := by
  simp only [Evaluation.power]
  split
  · exact Nat.le_refl _
  · rw [evaluate_levels', evaluate_levels', h.delegations, (h.ground hb).n]
    have hl : ∀ d, (S'.ground.live S.delegations.eraseDups).contains d = true →
        (S.ground.live S.delegations.eraseDups).contains d = true :=
      fun d c => List.contains_iff_mem.mpr
        (Ground.live_antitone (h.ground hb) _ (List.contains_iff_mem.mp c))
    exact level_mono (clamped_dominated hl (Ground.caps_antitone (h.ground hb) _)) (fun _ e => e) _ _



end Keyline
