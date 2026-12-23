import Keyline.Proof.Threshold.Stratum1

/-!
# Stratum 2 in both forms

The threshold form has no cap fixed point. An edge `c` is usable at `L` when
its own hop holds: `live(O, L, Sub, Iss)` in `c`'s own context, rooted at its
own subject. That is a mutual recursion across every context. The value form
instead computes the live set, then caps as a second least fixed point rising
from `Relay`, then one last pass over the clamped live edges.

They agree. Both directions go through `AtLeast`, `level`'s threshold
reading:

- _threshold to value_ (`atLeast_of_live`): induction on `Live`. A hop at `L`
  makes the edge live and its cap at least `L`, because the caps are a fixed
  point.
- _value to threshold_ (`live_of_atLeast`): an `AtLeast` derivation becomes a
  `Live` one as soon as every edge it uses has its hop. The hops come from
  induction over the value form's own iterates: first the live pass
  (`hop_of_live`), then the cap ascent (`hop_of_cap`).
-/

namespace Keyline

/-- An entry of a list that a map fixes is fixed itself. -/
theorem fixed_of_map_fixed {α : Type} {f : α → α} :
    ∀ {l : List α}, l.map f = l → ∀ a ∈ l, f a = a
  | [], _, _, m => absurd m List.not_mem_nil
  | b :: l, h, a, m => by
    simp only [List.map_cons, List.cons.injEq] at h
    cases List.mem_cons.mp m with
    | inl e => exact e ▸ h.1
    | inr m => exact fixed_of_map_fixed h.2 a m

/-- Standing reaches `l` exactly when it is some power at least `l`. -/
theorem reaching_some {l p : Power} : Reaching l (some p) ↔ l ≤ p := by
  simp [Reaching, height_some, Power.le_iff]

/-- Some standing is standing at least `Relay`. -/
theorem reaching_relay {o : Option Power} : Reaching .relay o ↔ o.isSome = true := by
  cases o <;> simp [Reaching, height, Power.rank]

/-- `Relay` is the bottom power. -/
theorem Power.relay_le (p : Power) : Power.relay ≤ p := by
  rw [Power.le_iff]; exact Nat.zero_le _

/-- Reaching a combination is reaching one side. -/
theorem Power.le_max_iff {l a b : Power} : l ≤ max a b ↔ l ≤ a ∨ l ≤ b := by
  simp only [Power.le_iff, Power.rank_max]; omega

/-- Reaching an attenuation is reaching both sides. -/
theorem Power.le_min_iff {l a b : Power} : l ≤ min a b ↔ l ≤ a ∧ l ≤ b := by
  simp only [Power.le_iff, Power.rank_min]; omega

namespace Threshold

variable (S : CertSet)

/-! ## The value form's passes, named -/

/-- The delegations evaluation reads. -/
abbrev dels : List Delegation := S.delegations.eraseDups
/-- The value form's live set. -/
abbrev vlive : List Delegation := S.ground.live (dels S)
/-- The value form's caps. -/
abbrev vcaps : List (Delegation × Power) := S.ground.caps (dels S) (vlive S)
/-- The final pass's edges: live, clamped by their caps. -/
abbrev final : List Edge := clamped (vlive S) (vcaps S)

/-- The value form's exclusion set for `c`'s own context. -/
abbrev vctx (c : Delegation) : Node → Bool := covered S.revocations (reaches S) c

/-! ## Contexts -/

/-- What the threshold form asks of an edge `c` used at `l`: a delegation of
the set, of at least that power, not revoked by its issuer or audience, whose
hop holds at `l` in its own context. -/
def Hop (c : Delegation) (l : Power) : Prop :=
  c ∈ S.delegations ∧ l ≤ c.power ∧ ¬CoveredTotal S c ∧
    ∃ o, OwnCtx S c o ∧ Live S o l c.subject c.issuer

/-- A delegation's own context excludes what the value form's does. -/
theorem ownCtx_excl {c : Delegation} {o : Ctx} (mc : c ∈ S.delegations) (nt : ¬CoveredTotal S c)
    (oc : OwnCtx S c o) : IsCtx S o ∧ ∀ x, Excl S o x ↔ vctx S c x = true := by
  cases o with
  | none =>
    refine ⟨trivial, fun x => ⟨False.elim, fun h => oc.2 ⟨x, (covered_iff S mc nt).mpr h⟩⟩⟩
  | some c' =>
    obtain ⟨rfl, hn⟩ := oc
    exact ⟨hn, fun x => covered_iff S mc nt⟩

/-- Every delegation of the set has its own context. -/
theorem ownCtx_exists {c : Delegation} (mc : c ∈ S.delegations) :
    ∃ o, OwnCtx S c o := by
  by_cases h : ∃ n, Covered S c n
  · exact ⟨some c, rfl, h⟩
  · exact ⟨none, mc, h⟩

/-- A derivation never ends at an excluded node. With `Live.isCtx`, this is why
the edge rule checks exclusion only at the audience: the feeds and the hop
already end at an issuer their contexts do not exclude, so a backend may test
`excl(X, Iss)` or `excl(O, Iss)` early to prune a join, and it changes no
answer. -/
theorem Live.stop {X : Ctx} {l : Power} {s x : Node} (h : Live S X l s x) : ¬Excl S X x := by
  cases h with
  | refl _ _ hx => exact hx
  | edge _ _ _ _ _ _ _ ha => exact ha

/-- A derivation at a threshold is one at every lower threshold. -/
theorem Live.lower {X : Ctx} {l l' : Power} (hl : l' ≤ l) {s x : Node} (h : Live S X l s x) :
    Live S X l' s x := by
  induction h with
  | refl hx hs he => exact .refl hx hs he
  | edge mc le _ _ oc _ nt ea ih₁ ih₂ ih₃ =>
    exact .edge mc (Power.le_trans hl le) (ih₁ hl) (ih₂ hl) oc (ih₃ hl) nt ea

/-- Every derivation lives in a context: the seed's `ctx(X)` carries through
the first feed, so the edge rule needs no `ctx(X)` of its own. -/
theorem Live.isCtx {X : Ctx} {l : Power} {s x : Node} (h : Live S X l s x) : IsCtx S X := by
  induction h with
  | refl hx _ _ => exact hx
  | edge _ _ _ _ _ _ _ _ ih₁ _ _ => exact ih₁

/-- A hop at a threshold is one at every lower threshold. -/
theorem Hop.lower {c : Delegation} {l l' : Power} (hl : l' ≤ l) (h : Hop S c l) : Hop S c l' := by
  obtain ⟨mc, lp, nt, o, oc, hop⟩ := h
  exact ⟨mc, Power.le_trans hl lp, nt, o, oc, Live.lower S hl hop⟩

/-! ## Value to threshold -/

/-- An `AtLeast` derivation is a `Live` one, in a context that excludes what
it excludes, once every edge it uses has its hop. -/
theorem live_of_atLeast {X : Ctx} (hX : IsCtx S X) {ex : Node → Bool}
    (hex : ∀ x, Excl S X x ↔ ex x = true) {E : List Edge} {l : Power}
    (hops : ∀ e ∈ E, l ≤ e.2 → Hop S e.1 l) {s x : Node}
    (h : AtLeast S.bound E ex l s x) : Live S X l s x := by
  induction h with
  | refl hs hx => exact .refl hX hs fun e => by rw [(hex _).mp e] at hx; cases hx
  | edge me le ha _ _ ih₁ ih₂ =>
    obtain ⟨mc, lp, nt, o, oc, hop⟩ := hops _ me le
    exact .edge mc lp ih₁ ih₂ oc hop nt fun e => by rw [(hex _).mp e] at ha; cases ha

/-- A delegation grounded in its own context is not revoked by its issuer:
the issuer is in its own reach, so its revocation excludes the very node the
route must end at. -/
theorem not_total {c : Delegation}
    (na : S.ground.revokedByAudience c = false) {E : List Edge} {l : Power}
    (h : AtLeast S.bound E (vctx S c) l c.subject c.issuer) : ¬CoveredTotal S c := by
  rintro ⟨_, r, mr, e, hi | ha⟩
  · have := h.stop
    have hc : vctx S c c.issuer = true :=
      (covered_eq S c c.issuer).mpr ⟨r, mr, e, by simp [adminReach, hi], by simp [exempt, hi]⟩
    rw [hc] at this; cases this
  · have := (revokedByAudience_iff S c).mpr ⟨r, mr, e, ha⟩
    rw [this] at na; cases na

/-- Every delegation the live pass finds has its hop at `Relay`. -/
theorem hop_of_live {c : Delegation} (m : c ∈ vlive S) : Hop S c .relay := by
  refine iterate_invariant (S.ground.liveStep (dels S)) (fun L => ∀ c ∈ L, Hop S c .relay)
    (fun L hL c mc => ?_) _ _ (fun _ m => absurd m List.not_mem_nil) c m
  obtain ⟨md, hp⟩ := List.mem_filter.mp mc
  have mS := mem_of_eraseDups S md
  simp only [Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true] at hp
  rcases hp with hc | ⟨na, gs⟩
  · exact hL c (List.contains_iff_mem.mp hc)
  · have ha : AtLeast S.bound (L.map fun d => (d, d.power)) (vctx S c) .relay
        c.subject c.issuer := atLeast_of_level ((reaching_relay).mpr gs)
    have nt := not_total S na ha
    obtain ⟨o, oc⟩ := ownCtx_exists S mS
    obtain ⟨hX, hex⟩ := ownCtx_excl S mS nt oc
    refine ⟨mS, Power.relay_le _, nt, o, oc, live_of_atLeast S hX hex ?_ ha⟩
    intro e me _
    obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
    exact hL d md

/-- Every cap the ascent reaches is backed by a hop at that level. -/
theorem hop_of_cap {e : Delegation × Power} (m : e ∈ vcaps S)
    (hl : (vlive S).contains e.1 = true) {l : Power} (le : l ≤ e.2) (lp : l ≤ e.1.power) :
    Hop S e.1 l := by
  refine iterate_invariant (S.ground.capStep (vlive S))
    (fun cs => ∀ e ∈ cs, (vlive S).contains e.1 = true → ∀ l, l ≤ e.2 → l ≤ e.1.power →
      Hop S e.1 l)
    (fun cs hc e me hl l le lp => ?_) _ _ ?_ e m hl l le lp
  · rw [Ground.capStep_eq] at me
    obtain ⟨⟨c, cp⟩, mcp, rfl⟩ := List.mem_map.mp me
    have hl : (vlive S).contains c = true := hl
    have relay := hop_of_live S (List.contains_iff_mem.mp hl)
    simp only [Ground.capRaise, hl, ↓reduceIte] at le lp ⊢
    revert le
    cases hg : S.ground.grounded (clamped (vlive S) cs) c with
    | none => exact fun le => hc _ mcp hl l le lp
    | some l' =>
      intro le
      rcases Power.le_max_iff.mp le with le | le
      · exact hc _ mcp hl l le lp
      · obtain ⟨-, le'⟩ := Power.le_min_iff.mp le
        have ha : AtLeast S.bound (clamped (vlive S) cs) (vctx S c) l c.subject c.issuer :=
          atLeast_of_level (by
            show Reaching l (S.ground.grounded (clamped (vlive S) cs) c)
            rw [hg]; exact reaching_some.mpr le')
        obtain ⟨mS, -, nt, -⟩ := relay
        obtain ⟨o, oc⟩ := ownCtx_exists S mS
        obtain ⟨hX, hex⟩ := ownCtx_excl S mS nt oc
        refine ⟨mS, lp, nt, o, oc, live_of_atLeast S hX hex ?_ ha⟩
        intro e' me' le''
        obtain ⟨⟨d, dp⟩, md, rfl⟩ := List.mem_map.mp me'
        obtain ⟨md, dl⟩ := List.mem_filter.mp md
        obtain ⟨l₁, l₂⟩ := Power.le_min_iff.mp le''
        exact hc _ md dl l l₁ l₂
  · intro e me hl l le _
    obtain ⟨d, _, rfl⟩ := List.mem_map.mp me
    exact Hop.lower S le (hop_of_live S (List.contains_iff_mem.mp hl))

/-- Every edge of the final pass has its hop wherever its weight reaches. -/
theorem hop_of_final {e : Edge} (m : e ∈ final S) {l : Power} (le : l ≤ e.2) : Hop S e.1 l := by
  obtain ⟨⟨c, cp⟩, mc, rfl⟩ := List.mem_map.mp m
  obtain ⟨mc, hl⟩ := List.mem_filter.mp mc
  obtain ⟨l₁, l₂⟩ := Power.le_min_iff.mp le
  exact hop_of_cap S mc hl l₁ l₂

/-! ## Threshold to value -/

/-- The caps are keyed by the delegations evaluation reads. -/
theorem vcaps_keys : (vcaps S).map Prod.fst = dels S := S.ground.caps_keys _ _

/-- The final pass's edges lie inside the universe. -/
theorem final_within : EdgesWithin S.bound (final S) :=
  within_of_subset S fun e me => by
    obtain ⟨⟨c, cp⟩, mc, rfl⟩ := List.mem_map.mp me
    have : c ∈ dels S := by
      rw [← vcaps_keys]; exact List.mem_map_of_mem (f := Prod.fst) (List.mem_filter.mp mc).1
    exact mem_of_eraseDups S this

/-- A hop at `l` over the final edges puts its edge in the final pass at
`l`: the edge is live, and its cap is at least `l` because the caps are a
fixed point. -/
theorem final_of_hop {c : Delegation} (mc : c ∈ S.delegations)
    (na : S.ground.revokedByAudience c = false) {l : Power} (lp : l ≤ c.power)
    (h : Reaching l (S.ground.grounded (final S) c)) :
    ∃ cp, (c, min cp c.power) ∈ final S ∧ l ≤ min cp c.power := by
  have md : c ∈ dels S := List.mem_eraseDups.mpr mc
  -- live: the hop over the final edges is a route over the live ones
  have hlive : c ∈ vlive S := by
    show c ∈ S.ground.live (dels S)
    rw [← S.ground.live_fixed (dels S)]
    apply List.mem_filter.mpr ⟨md, ?_⟩
    simp only [Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_eq_eq_not, Bool.not_true]
    refine .inr ⟨na, (reaching_relay).mp ?_⟩
    have dom : Dominated (final S) ((vlive S).map fun d => (d, d.power)) := by
      intro e me
      obtain ⟨⟨d, dp⟩, md, rfl⟩ := List.mem_map.mp me
      exact ⟨(d, d.power), List.mem_map_of_mem (List.contains_iff_mem.mp (List.mem_filter.mp md).2),
        rfl, Power.min_le_right _ _⟩
    have := level_mono (n := S.bound) (ex := vctx S c) (ex' := vctx S c) dom (fun _ e => e)
      c.subject c.issuer
    have hr : Reaching .relay (S.ground.grounded (final S) c) :=
      Nat.le_trans (by simp [Power.rank]) h
    exact Nat.le_trans hr this
  have hl : (vlive S).contains c = true := List.contains_iff_mem.mpr hlive
  obtain ⟨⟨c', cp⟩, mcp, rfl⟩ : ∃ e ∈ vcaps S, e.1 = c := by
    have : c ∈ (vcaps S).map Prod.fst := by rw [vcaps_keys]; exact md
    obtain ⟨e, me, he⟩ := List.mem_map.mp this
    exact ⟨e, me, he⟩
  have fixed := fixed_of_map_fixed
    (by rw [← Ground.capStep_eq]; exact S.ground.caps_fixed _ _) _ mcp
  simp only [Ground.capRaise, hl, ↓reduceIte, Prod.mk.injEq, true_and] at fixed
  refine ⟨cp, List.mem_map.mpr ⟨(c', cp), List.mem_filter.mpr ⟨mcp, hl⟩, rfl⟩, ?_⟩
  cases hg : S.ground.grounded (final S) c' with
  | none => rw [hg] at h; simp [Reaching, height] at h
  | some l' =>
    rw [hg] at h fixed
    simp only at fixed
    have le' := reaching_some.mp h
    refine Power.le_min_iff.mpr ⟨?_, lp⟩
    rw [← fixed]
    exact Power.le_max_iff.mpr (.inr (Power.le_min_iff.mpr ⟨lp, le'⟩))

/-- A `Live` derivation is an `AtLeast` one over the final edges, in any
exclusion set that matches its context. -/
theorem atLeast_of_live {X : Ctx} {l : Power} {s x : Node} (h : Live S X l s x) :
    ∀ ex : Node → Bool, (∀ y, Excl S X y ↔ ex y = true) →
      AtLeast S.bound (final S) ex l s x := by
  induction h with
  | refl _ hs he =>
    intro ex hex
    exact .refl hs (by cases h : ex _; rfl; exact absurd ((hex _).mpr h) he)
  | @edge c x o l s mc lp _ _ oc _ nt ea ih₁ ih₂ ih₃ =>
    intro ex hex
    obtain ⟨_, hexo⟩ := ownCtx_excl S mc nt oc
    have hop := ih₃ (vctx S c) hexo
    have na : S.ground.revokedByAudience c = false := by
      cases h : S.ground.revokedByAudience c
      · rfl
      · obtain ⟨r, mr, e, ha⟩ := (revokedByAudience_iff S c).mp h
        exact absurd ⟨mc, r, mr, e, .inr ha⟩ nt
    obtain ⟨cp, mf, le⟩ := final_of_hop S mc na lp (level_of_atLeast (final_within S) hop)
    exact .edge (e := (c, min cp c.power)) mf le
      (by cases h : ex c.audience; rfl; exact absurd ((hex _).mpr h) ea)
      (ih₁ ex hex) (ih₂ ex hex)

/-! ## The forms agree -/

/-- _Stratum 2 agrees._ The threshold form's live pass in the empty context
holds exactly at the thresholds the value form's levels reach. -/
theorem live_iff {l : Power} {s x : Nat} :
    Live S none l s x ↔ Reaching l ((evaluate S).levels.get s x) := by
  rw [evaluate_levels']
  constructor
  · intro h
    exact level_of_atLeast (final_within S) (atLeast_of_live S h _ fun _ => by simp [Excl])
  · intro h
    exact live_of_atLeast S (X := none) trivial (ex := fun _ => false) (fun _ => by simp [Excl])
      (fun e me le => hop_of_final S me le) (atLeast_of_level h)

/-- _The forms agree on effective power._ -/
theorem effective_iff {s x : Nat} {l : Power} :
    Effective S s x l ↔ (evaluate S).power s x = some l := by
  simp only [Effective, Evaluation.power]
  split
  · simp [eq_comm]
  · rw [live_iff]
    constructor
    · rintro ⟨h, top⟩
      cases e : (evaluate S).levels.get s x with
      | none => rw [e] at h; simp [Reaching, height] at h
      | some p =>
        have lp := reaching_some.mp (e ▸ h)
        have pl := top p ((live_iff S).mpr (by rw [e]; exact reaching_some.mpr (Power.le_refl _)))
        rw [Power.le_iff] at lp pl
        exact congrArg some (Power.rank_injective (by omega)).symm
    · intro e
      rw [e]
      refine ⟨reaching_some.mpr (Power.le_refl _), fun l' h' => ?_⟩
      have := (live_iff S).mp h'
      rw [e] at this
      exact reaching_some.mp this

/-- _The forms agree on liveness._ -/
theorem isLive_iff {c : Delegation} : IsLive S c ↔ (evaluate S).isLive c = true := by
  simp only [Evaluation.isLive, evaluate_live]
  constructor
  · rintro ⟨nt, o, l, oc, hop⟩
    have mc : c ∈ S.delegations := by
      cases o with
      | none => exact oc.1
      | some c' => obtain ⟨rfl, n, hn⟩ := oc; exact hn.1
    obtain ⟨_, hexo⟩ := ownCtx_excl S mc nt oc
    have na : S.ground.revokedByAudience c = false := by
      cases h : S.ground.revokedByAudience c
      · rfl
      · obtain ⟨r, mr, e, ha⟩ := (revokedByAudience_iff S c).mp h
        exact absurd ⟨mc, r, mr, e, .inr ha⟩ nt
    have := final_of_hop S mc na (Power.relay_le _)
      (level_of_atLeast (final_within S) (atLeast_of_live S (Live.lower S (Power.relay_le l) hop)
        (vctx S c) hexo))
    obtain ⟨cp, mf, _⟩ := this
    obtain ⟨⟨c', cp'⟩, mcp, he⟩ := List.mem_map.mp mf
    simp only [Prod.mk.injEq] at he
    obtain ⟨rfl, -⟩ := he
    exact (List.mem_filter.mp mcp).2
  · intro h
    obtain ⟨_, -, nt, o, oc, hop⟩ := hop_of_live S (List.contains_iff_mem.mp h)
    exact ⟨nt, o, .relay, oc, hop⟩

end Threshold

end Keyline
