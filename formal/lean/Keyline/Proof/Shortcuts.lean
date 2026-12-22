import Keyline.Proof.Coverage

/-!
# Any sound and closed caps give the model's levels

The model finds the live set from nothing, one round per link of the longest
chain, and then every cap from `Relay`. `ReferenceKeyline`'s evaluator does less:

- every uncovered delegation is usable from the first round, live or not;
- an uncovered delegation's cap is its power, not the lesser of that and its
  issuer's level.

This file says why the answers are the same. Take any edges `E` that are, at some
level `l`,

- _sound_ (`Sound`): a covered delegation in `E` at `l` conveys `l` in the model;
- _closed_ (`Closed`): a delegation with a route at `l` over `E`, in its own
  context, is in `E` at `l`.

Then `E` and the model's final edges derive the same standing at `l`
(`atLeast_final`, `atLeast_of_closed`). Soundness asks nothing of an uncovered
delegation: a derivation steps along an edge only from an issuer it has already
reached, and for an uncovered delegation that alone makes it live.

"Covered" means `touched` here: some covered node stands over the subject.
-/

namespace Keyline

namespace Threshold

variable (S : CertSet)

/-- `h` is live and conveys at least `l` in the model. -/
def Conveys (h : Delegation) (l : Power) : Prop := ∃ c, (h, c) ∈ final S ∧ l ≤ c

/-- At level `l`, the edges `E` are delegations of the set within their power,
and each covered one conveys `l` in the model. -/
def Sound (E : List Edge) (l : Power) : Prop :=
  ∀ e ∈ E, l ≤ e.2 → e.1 ∈ S.delegations ∧ l ≤ e.1.power ∧
    (touched S e.1 = true → Conveys S e.1 l)

/-- At level `l`, the edges `E` hold every delegation that has a route over them
in its own context, and that its audience did not revoke. -/
def Closed (E : List Edge) (l : Power) : Prop :=
  ∀ h ∈ S.delegations, S.ground.revokedByAudience h = false → l ≤ h.power →
    AtLeast S.bound E (vctx S h) l h.subject h.issuer → ∃ c, (h, c) ∈ E ∧ l ≤ c

variable {S}

/-- What conveys a level conveys every lower one. -/
theorem Conveys.lower {h : Delegation} {l l' : Power} (hl : l' ≤ l) (c : Conveys S h l) :
    Conveys S h l' :=
  let ⟨p, m, le⟩ := c
  ⟨p, m, Power.le_trans hl le⟩

/-- A delegation that conveys a level is one of the set, of at least that
power. -/
theorem Conveys.within {h : Delegation} {l : Power} (c : Conveys S h l) :
    h ∈ S.delegations ∧ l ≤ h.power :=
  let ⟨_, m, le⟩ := c
  let k := hop_of_final S m le
  ⟨k.1, k.2.1⟩

/-- A delegation conveys a level only if its audience did not revoke it. -/
theorem Conveys.audience {h : Delegation} {l : Power} (c : Conveys S h l) :
    S.ground.revokedByAudience h = false := by
  obtain ⟨_, m, le⟩ := c
  obtain ⟨mh, _, nt, _⟩ := hop_of_final S m le
  cases ra : S.ground.revokedByAudience h
  · rfl
  · obtain ⟨r, mr, e, ha⟩ := (revokedByAudience_iff S h).mp ra
    exact absurd ⟨mh, r, mr, e, .inr ha⟩ nt

/-- A delegation conveys a level only if its issuer has that level over its
subject, on a route that avoids every node covered for it. -/
theorem Conveys.route {h : Delegation} {l : Power} (c : Conveys S h l) :
    AtLeast S.bound (final S) (vctx S h) l h.subject h.issuer := by
  obtain ⟨_, m, le⟩ := c
  obtain ⟨mh, _, nt, o, oc, d⟩ := hop_of_final S m le
  exact atLeast_of_live S d _ (ownCtx_excl S mh nt oc).2

/-- A route in its own context is all that a delegation needs to convey a
level. -/
theorem conveys_of_route {h : Delegation} (mh : h ∈ S.delegations)
    (na : S.ground.revokedByAudience h = false) {l : Power} (lp : l ≤ h.power)
    (d : AtLeast S.bound (final S) (vctx S h) l h.subject h.issuer) : Conveys S h l :=
  let ⟨_, m, le⟩ := final_of_hop S mh na lp (level_of_atLeast (final_within S) d)
  ⟨_, m, le⟩

/-- An uncovered delegation needs less: a route in any context at all. -/
theorem conveys_of_untouched {h : Delegation} (mh : h ∈ S.delegations)
    (un : touched S h = false) {l : Power} (lp : l ≤ h.power) {ex : Node → Bool}
    (d : AtLeast S.bound (final S) ex l h.subject h.issuer) : Conveys S h l := by
  have hE : ∀ e ∈ final S, e.1 ∈ S.delegations := fun e me =>
    (hop_of_final S me (Power.le_refl _)).1
  have r : Reaching l (S.ground.grounded (final S) h) := by
    rw [grounded_of_untouched un mh hE]
    exact level_of_atLeast (final_within S) (d.fewer fun _ _ => rfl)
  have na : S.ground.revokedByAudience h = false := by
    cases ra : S.ground.revokedByAudience h
    · rfl
    · rw [ungrounded_of_audience un mh ra hE] at r
      simp [Reaching, height] at r
  exact conveys_of_route mh na lp (atLeast_of_level r)

/-- The live delegations are those that convey `Relay`. -/
theorem mem_live_iff {h : Delegation} : h ∈ vlive S ↔ Conveys S h .relay := by
  constructor
  · intro m
    have mk : h ∈ (vcaps S).map Prod.fst := by
      rw [vcaps_keys]
      exact List.mem_eraseDups.mpr (hop_of_live S m).1
    obtain ⟨⟨h, c⟩, mc, rfl⟩ := List.mem_map.mp mk
    exact ⟨min c h.power, List.mem_map.mpr
      ⟨(h, c), List.mem_filter.mpr ⟨mc, List.contains_iff_mem.mpr m⟩, rfl⟩, Power.relay_le _⟩
  · rintro ⟨_, m, _⟩
    obtain ⟨⟨h', c⟩, mc, e⟩ := List.mem_map.mp m
    cases e
    exact List.contains_iff_mem.mp (List.mem_filter.mp mc).2

/-- _Sound edges derive nothing the model does not._ This holds in every
context. -/
theorem atLeast_final {E : List Edge} {l : Power} (sound : Sound S E l) {ex : Node → Bool}
    {s x : Node} (d : AtLeast S.bound E ex l s x) : AtLeast S.bound (final S) ex l s x := by
  induction d with
  | refl hs hx => exact .refl hs hx
  | @edge e s me le ha _ _ ih₁ ih₂ =>
    obtain ⟨mh, lp, cov⟩ := sound e me le
    have c : Conveys S e.1 l := by
      cases t : touched S e.1
      · exact conveys_of_untouched mh t lp ih₂
      · exact cov t
    obtain ⟨p, m, lep⟩ := c
    exact .edge (e := (e.1, p)) m lep ha ih₁ ih₂

/-- Closed edges derive whatever the threshold form does, in a matching
context. -/
theorem atLeast_of_live_closed {E : List Edge} {l : Power} (closed : Closed S E l) {X : Ctx}
    {s x : Node} (d : Live S X l s x) :
    ∀ ex : Node → Bool, (∀ y, Excl S X y ↔ ex y = true) → AtLeast S.bound E ex l s x := by
  induction d with
  | refl _ hs he =>
    intro ex hex
    exact .refl hs (by cases h : ex _; rfl; exact absurd ((hex _).mpr h) he)
  | @edge c x o l s mc lp _ _ oc _ nt ea ih₁ ih₂ ih₃ =>
    intro ex hex
    have na : S.ground.revokedByAudience c = false := by
      cases h : S.ground.revokedByAudience c
      · rfl
      · obtain ⟨r, mr, e, ha⟩ := (revokedByAudience_iff S c).mp h
        exact absurd ⟨mc, r, mr, e, .inr ha⟩ nt
    obtain ⟨p, m, le⟩ := closed c mc na lp (ih₃ closed _ (ownCtx_excl S mc nt oc).2)
    exact .edge (e := (c, p)) m le
      (by cases h : ex c.audience; rfl; exact absurd ((hex _).mpr h) ea)
      (ih₁ closed ex hex) (ih₂ closed ex hex)

/-- _Closed edges derive all that the model does,_ with nothing excluded. -/
theorem atLeast_of_closed {E : List Edge} {l : Power} (closed : Closed S E l) {s x : Node}
    (d : AtLeast S.bound (final S) (fun _ => false) l s x) :
    AtLeast S.bound E (fun _ => false) l s x :=
  atLeast_of_live_closed closed
    (live_of_atLeast S (X := none) trivial (fun _ => by simp [Excl])
      (fun _ me le => hop_of_final S me le) d)
    _ fun _ => by simp [Excl]

/-- _Closed edges hold a route for every delegation at each level it conveys,_
in its own context. -/
theorem route_of_closed {E : List Edge} {l : Power} (closed : Closed S E l) {h : Delegation}
    (c : Conveys S h l) : AtLeast S.bound E (vctx S h) l h.subject h.issuer := by
  obtain ⟨_, m, le⟩ := c
  obtain ⟨mh, _, nt, o, oc, d⟩ := hop_of_final S m le
  exact atLeast_of_live_closed closed d _ (ownCtx_excl S mh nt oc).2

/-- `evaluate`'s levels, as derivations over the final edges. -/
theorem levels_iff {l : Power} {s x : Nat} :
    Reaching l ((evaluate S).levels.get s x) ↔
      AtLeast S.bound (final S) (fun _ => false) l s x := by
  rw [evaluate_levels']
  exact level_iff_atLeast (final_within S)

/-- _Edges that are sound and closed at a level give the model's answers there._ -/
theorem levels_of_sound_closed {E : List Edge} {l : Power} (sound : Sound S E l)
    (closed : Closed S E l) {s x : Nat} :
    AtLeast S.bound E (fun _ => false) l s x ↔ Reaching l ((evaluate S).levels.get s x) := by
  rw [levels_iff]
  exact ⟨atLeast_final sound, atLeast_of_closed closed⟩

/-! ## The API's answers -/

/-- No cap is above its delegation's power. -/
theorem cap_le_power {e : Delegation × Power} (m : e ∈ vcaps S) : e.2 ≤ e.1.power := by
  refine iterate_invariant (S.ground.capStep (vlive S)) (fun cs => ∀ e ∈ cs, e.2 ≤ e.1.power)
    (fun cs hc e me => ?_) _ _ (fun e me => ?_) e m
  · rw [Ground.capStep_eq] at me
    obtain ⟨⟨h, c⟩, mc, rfl⟩ := List.mem_map.mp me
    have hc : c ≤ h.power := hc _ mc
    simp only [Ground.capRaise]
    split
    · split
      · simp only [Power.le_iff, Power.rank_max, Power.rank_min] at hc ⊢; omega
      · exact hc
    · exact hc
  · obtain ⟨d, _, rfl⟩ := List.mem_map.mp me
    exact Power.relay_le _

/-- A live delegation's cap is the most it conveys. -/
theorem le_cap_iff {h : Delegation} {c l : Power} (m : (h, c) ∈ vcaps S) (lv : h ∈ vlive S) :
    l ≤ c ↔ Conveys S h l := by
  have hl : (vlive S).contains h = true := List.contains_iff_mem.mpr lv
  constructor
  · intro le
    exact ⟨min c h.power, List.mem_map.mpr ⟨(h, c), List.mem_filter.mpr ⟨m, hl⟩, rfl⟩,
      Power.le_min_iff.mpr ⟨le, Power.le_trans le (cap_le_power m)⟩⟩
  · intro k
    have r : Reaching l (S.ground.grounded (final S) h) :=
      level_of_atLeast (final_within S) k.route
    have fixed := fixed_of_map_fixed
      (by rw [← Ground.capStep_eq]; exact S.ground.caps_fixed _ _) _ m
    simp only [Ground.capRaise, hl, ↓reduceIte, Prod.mk.injEq, true_and] at fixed
    cases hg : S.ground.grounded (final S) h with
    | none => rw [hg] at r; simp [Reaching, height] at r
    | some p =>
      rw [hg] at r fixed
      simp only at fixed
      rw [← fixed]
      exact Power.le_max_iff.mpr (.inr (Power.le_min_iff.mpr ⟨k.within.2, reaching_some.mp r⟩))

/-- `conveyed_power(h)` is the most that `h` conveys. -/
theorem conveyed_iff {h : Delegation} {l : Power} :
    Reaching l ((evaluate S).conveyed h) ↔ Conveys S h l := by
  have key : (evaluate S).conveyed h =
      ((vcaps S).filter fun (d, _) => (vlive S).contains d).lookup h := rfl
  rw [key]
  cases hc : ((vcaps S).filter fun (d, _) => (vlive S).contains d).lookup h with
  | some c =>
    obtain ⟨a, b, e, _⟩ := List.lookup_eq_some_iff.mp hc
    have m : (h, c) ∈ (vcaps S).filter fun (d, _) => (vlive S).contains d := by
      rw [e]; exact List.mem_append_right _ List.mem_cons_self
    obtain ⟨m, lv⟩ := List.mem_filter.mp m
    rw [reaching_some]
    exact le_cap_iff m (List.contains_iff_mem.mp lv)
  | none =>
    refine ⟨fun r => by simp [Reaching, height] at r, fun k => ?_⟩
    obtain ⟨p, m, _⟩ := k
    obtain ⟨⟨d, c⟩, mc, e⟩ := List.mem_map.mp m
    cases e
    have := List.lookup_eq_none_iff.mp hc _ mc
    simp at this

/-- `is_live(h)` says whether `h` conveys anything. -/
theorem isLive_iff_conveys {h : Delegation} :
    (evaluate S).isLive h = true ↔ Conveys S h .relay := by
  rw [← mem_live_iff]
  simp only [Evaluation.isLive, evaluate_live]
  exact List.contains_iff_mem

end Threshold

end Keyline
