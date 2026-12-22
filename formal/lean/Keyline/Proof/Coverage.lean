import Keyline.Proof.Seniority

/-!
# Coverage that touches no route changes nothing

A revocation of `h` by `k` _covers_ `k` and every node in `k`'s admin reach,
except `h`'s own subject when a third party revokes an Admin delegation
(`covered`). `h` is live only if a route for it avoids every covered node.

The first shortcut of `ReferenceKeyline`'s evaluator: a revoked delegation
none of whose covered nodes stands over its subject in the positive graph is
treated as if it were not revoked. `untouched_revocations_are_inert` is the
claim that this preserves every answer: a set evaluates the same without the
revocations of every such delegation.

Two facts make it so. A route for `h` transits only nodes standing over its
subject, so excluding nodes that do not leaves every route (`AtLeast.swap`).
And revocation by the audience, which excludes no node on the route, needs no
exception: if `h` could be live then its audience stands over its subject,
through `h` itself, and is in its own admin reach.

An evaluator may also skip a covered delegation whose issuer or subject is
covered: it is dead (`grounded_of_covered_endpoint`).
-/

namespace Keyline

/-- Some node covered for `h` stands over its subject in the positive graph:
`h`'s revocations could take a route away. -/
def touched (S : CertSet) (h : Delegation) : Bool :=
  (List.range S.bound).any fun x =>
    ((reaches S).get h.subject x).isSome && covered S.revocations (reaches S) h x

/-- `S` without the revocations of delegations they do not touch, over the
same universe. -/
def CertSet.touching (S : CertSet) : CertSet :=
  { S with size := S.bound, revocations := S.revocations.filter fun r => touched S r.revoke }

section
variable {S : CertSet} {h : Delegation}

/-- `touched` without the universe: some covered node stands over the
subject. -/
theorem touched_iff : touched S h = true ↔ ∃ x : Nat,
    ((reaches S).get h.subject x).isSome = true ∧
      covered S.revocations (reaches S) h x = true := by
  simp only [touched, List.any_eq_true, List.mem_range, Bool.and_eq_true]
  constructor
  · rintro ⟨x, _, c⟩
    exact ⟨x, c⟩
  · rintro ⟨x, stands, c⟩
    refine ⟨x, ?_, stands, c⟩
    rcases Nat.lt_or_ge x S.bound with hx | hx
    · exact hx
    · rw [show (reaches S).get h.subject x = none from level_out (.inr hx)] at stands
      cases stands

/-- No node with standing over an untouched delegation's subject is covered. -/
theorem uncovered_of_untouched (un : touched S h = false) {x : Nat}
    (stands : ((reaches S).get h.subject x).isSome = true) :
    covered S.revocations (reaches S) h x = false := by
  cases c : covered S.revocations (reaches S) h x
  · rfl
  · rw [touched_iff.mpr ⟨x, stands, c⟩] at un
    cases un

/-- Standing over a subject along edges of the set is standing in its positive
graph. -/
theorem stands_of_atLeast {E : List Edge} (hE : ∀ e ∈ E, e.1 ∈ S.delegations)
    {ex : Node → Bool} {l : Power} {a b : Nat} (d : AtLeast S.bound E ex l a b) :
    ((reaches S).get a b).isSome = true :=
  reaching_relay.mp (level_of_atLeast (reaches_within S) (d.standing fun e me =>
    ⟨(e.1, e.1.power), List.mem_map_of_mem (hE e me), rfl⟩))

/-- An untouched delegation is grounded exactly as if nothing were excluded. -/
theorem grounded_of_untouched (un : touched S h = false) (mh : h ∈ S.delegations)
    {E : List Edge} (hE : ∀ e ∈ E, e.1 ∈ S.delegations) :
    S.ground.grounded E h = (level S.bound E fun _ => false).get h.subject h.issuer := by
  have within := within_of_subset S hE
  have hG : ∀ e ∈ E, ∃ g ∈ S.delegations.map (fun d => (d, d.power)), g.1 = e.1 :=
    fun e me => ⟨(e.1, e.1.power), List.mem_map_of_mem (hE e me), rfl⟩
  have clear : ∀ x : Nat, AtLeast S.bound (S.delegations.map fun d => (d, d.power))
      (fun _ => false) .relay h.subject x → covered S.revocations (reaches S) h x = false :=
    fun x d => uncovered_of_untouched un
      (reaching_relay.mp (level_of_atLeast (reaches_within S) d))
  have root : AtLeast S.bound (S.delegations.map fun d => (d, d.power))
      (fun _ => false) .relay h.subject h.subject := .refl (S.delegation_within mh).2.2 rfl
  apply eq_of_reaching
  intro l
  simp only [Ground.grounded, CertSet.ground]
  rw [level_iff_atLeast within, level_iff_atLeast within]
  exact ⟨AtLeast.fewer fun _ _ => rfl, AtLeast.swap hG clear root⟩

/-- An untouched delegation that its audience revoked has no route: with one,
its audience would stand over its subject through it, and be covered. -/
theorem ungrounded_of_audience (un : touched S h = false) (mh : h ∈ S.delegations)
    (ra : S.ground.revokedByAudience h = true)
    {E : List Edge} (hE : ∀ e ∈ E, e.1 ∈ S.delegations) :
    S.ground.grounded E h = none := by
  rw [grounded_of_untouched un mh hE]
  cases g : (level S.bound E fun _ => false).get h.subject h.issuer with
  | none => rfl
  | some p =>
    have d : AtLeast S.bound E (fun _ => false) .relay h.subject h.issuer :=
      atLeast_of_level (reaching_relay.mpr (by rw [g]; rfl))
    have d' := d.standing (G := S.delegations.map fun d => (d, d.power)) fun e me =>
      ⟨(e.1, e.1.power), List.mem_map_of_mem (hE e me), rfl⟩
    have whole : AtLeast S.bound (S.delegations.map fun d => (d, d.power))
        (fun _ => false) .relay h.subject h.audience :=
      .edge (e := (h, h.power)) (List.mem_map.mpr ⟨h, mh, rfl⟩)
        (Power.relay_le _) rfl (.refl d.root.1 rfl) d'
    have open_ := uncovered_of_untouched un
      (reaching_relay.mp (level_of_atLeast (reaches_within S) whole))
    obtain ⟨r, mr, hr, ha⟩ := (Threshold.revokedByAudience_iff S h).mp ra
    have shut := (Threshold.covered_eq S h h.audience).mpr
      ⟨r, mr, hr, by simp [adminReach, ha], by simp [exempt, ha]⟩
    rw [shut] at open_
    cases open_

/-- A delegation whose issuer or subject is covered has no route, over any
edges, so it is dead. -/
theorem grounded_of_covered_endpoint {E : List Edge}
    (c : covered S.revocations (reaches S) h h.issuer = true ∨
      covered S.revocations (reaches S) h h.subject = true) :
    S.ground.grounded E h = none := by
  cases g : S.ground.grounded E h with
  | none => rfl
  | some p =>
    have d := atLeast_of_level (n := S.bound) (E := E)
      (ex := covered S.revocations (reaches S) h) (s := h.subject) (x := h.issuer)
      (reaching_relay.mpr (by
        show (S.ground.grounded E h).isSome = true
        rw [g]; rfl))
    rcases c with c | c
    · rw [d.stop] at c; cases c
    · rw [d.root.2] at c; cases c

end

/-! ## The whole evaluation -/

section
variable (S : CertSet)

/-- Dropping untouched delegations' revocations keeps the universe. -/
theorem touching_bound : S.touching.bound = S.bound := by
  apply Nat.le_antisymm
  · apply CertSet.bound_le_of _ (Nat.le_refl _)
    · exact fun d md => S.delegation_within md
    · exact fun r mr => S.revoker_within (List.mem_filter.mp mr).1
  · exact foldl_bound_ge_init _ _

/-- Stratum 1 ignores revocations, so dropping some keeps the positive graph. -/
theorem touching_reaches : reaches S.touching = reaches S := by
  simp only [reaches, touching_bound]
  rfl

/-- Dropping untouched delegations' revocations leaves the coverage of every
touched one. -/
theorem touching_covered {h : Delegation} (t : touched S h = true) (x : Node) :
    covered S.touching.revocations (reaches S) h x = covered S.revocations (reaches S) h x := by
  rw [Bool.eq_iff_iff]
  simp only [covered, CertSet.touching, List.any_eq_true, List.mem_filter, Bool.and_eq_true,
    beq_iff_eq]
  constructor
  · rintro ⟨r, ⟨mr, _⟩, c⟩
    exact ⟨r, mr, c⟩
  · rintro ⟨r, mr, c⟩
    exact ⟨r, ⟨mr, by rw [c.1.1]; exact t⟩, c⟩

/-- No revocation names an untouched delegation once they are dropped. -/
theorem touching_uncovered {h : Delegation} (un : touched S h = false) (x : Node) :
    covered S.touching.revocations (reaches S) h x = false := by
  rw [Bool.eq_false_iff]
  simp only [covered, CertSet.touching, ne_eq, List.any_eq_true, List.mem_filter,
    Bool.and_eq_true, beq_iff_eq, not_exists]
  rintro r ⟨⟨_, t⟩, ⟨e, _⟩, _⟩
  rw [e, un] at t
  cases t

/-- Dropping untouched delegations' revocations grounds every delegation as
before. -/
theorem touching_grounded {h : Delegation} (mh : h ∈ S.delegations)
    {E : List Edge} (hE : ∀ e ∈ E, e.1 ∈ S.delegations) :
    S.touching.ground.grounded E h = S.ground.grounded E h := by
  cases t : touched S h with
  | true =>
    simp only [Ground.grounded, CertSet.ground, touching_bound, touching_reaches]
    rw [funext (touching_covered S t)]
  | false =>
    rw [grounded_of_untouched t mh hE]
    simp only [Ground.grounded, CertSet.ground, touching_bound, touching_reaches]
    rw [funext (touching_uncovered S t)]

/-- Dropping them lets no delegation past its audience's revocation. -/
theorem touching_joins {h : Delegation} (mh : h ∈ S.delegations)
    {E : List Edge} (hE : ∀ e ∈ E, e.1 ∈ S.delegations) :
    (!S.touching.ground.revokedByAudience h && (S.touching.ground.grounded E h).isSome) =
      (!S.ground.revokedByAudience h && (S.ground.grounded E h).isSome) := by
  rw [touching_grounded S mh hE]
  cases ra : S.ground.revokedByAudience h with
  | false =>
    have : S.touching.ground.revokedByAudience h = false := by
      rw [Bool.eq_false_iff, ne_eq, Threshold.revokedByAudience_iff] at ra ⊢
      exact fun ⟨r, mr, c⟩ => ra ⟨r, (List.mem_filter.mp mr).1, c⟩
    rw [this]
  | true =>
    cases t : touched S h with
    | true =>
      have : S.touching.ground.revokedByAudience h = true := by
        rw [Threshold.revokedByAudience_iff] at ra ⊢
        obtain ⟨r, mr, hr, ha⟩ := ra
        exact ⟨r, List.mem_filter.mpr ⟨mr, by rw [hr]; exact t⟩, hr, ha⟩
      rw [this]
    | false => simp [ungrounded_of_audience t mh ra hE]

/-- The live set is the same without untouched delegations' revocations. -/
theorem touching_live :
    S.touching.ground.live S.delegations.eraseDups = S.ground.live S.delegations.eraseDups := by
  apply iterate_congr _ _ (fun L => ∀ d ∈ L, d ∈ S.delegations)
  · exact fun L _ d md => mem_of_eraseDups S (List.mem_filter.mp md).1
  · intro L hL
    apply List.filter_congr
    intro h mh
    rw [touching_joins S (mem_of_eraseDups S mh) fun e me => by
      obtain ⟨d, md, rfl⟩ := List.mem_map.mp me; exact hL d md]
  · exact fun _ m => absurd m List.not_mem_nil

/-- The caps are the same without untouched delegations' revocations. -/
theorem touching_caps (live : List Delegation) :
    S.touching.ground.caps S.delegations.eraseDups live =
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
    rw [touching_grounded S (hc e me) fun e' me' => by
      obtain ⟨⟨d, c⟩, mc, rfl⟩ := List.mem_map.mp me'
      exact hc (d, c) (List.mem_filter.mp mc).1]
  · intro e me
    obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
    exact mem_of_eraseDups S md

/-- _Coverage that touches no route changes nothing._ A set evaluates the same
without the revocations of every delegation whose covered nodes all lack
standing over its subject: same live set, same caps, same levels. -/
theorem untouched_revocations_are_inert : evaluate S.touching = evaluate S := by
  have hn : S.touching.ground.n = S.ground.n := touching_bound S
  simp only [evaluate, show S.touching.delegations = S.delegations from rfl, touching_live,
    touching_caps, hn]

end

end Keyline
