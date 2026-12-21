import Keyline.Proof.Threshold.Stratum2

/-!
# Seniority needs no rule

The README's claim: "You cannot revoke the branch you stand on: an edge
_above_ your admin reach never routes through it, so your revocation of it is
inert." Here it is a theorem, `revocation_from_below_is_inert`: if no node in
`k`'s admin reach stands over `h`'s subject in the positive graph without `h`
itself, then `k`'s revocation of `h` changes no answer.

"Without `h`" is what makes this seniority rather than a triviality. The role
`h` supplies stands over the subject, but only through `h`, and a route for
`h` never needs `h`: a derivation that uses `h` contains a smaller derivation
of the same goal (`AtLeast.avoid`). So the nodes a route for `h` can transit
are the ones standing over the subject without it.
-/

namespace Keyline

namespace AtLeast

variable {n : Nat} {E : List Edge} {ex : Node → Bool} {l : Power}

/-- More exclusions derive no more. -/
theorem fewer {ex' : Node → Bool} (h : ∀ x, ex' x = false → ex x = false) {a b : Node}
    (d : AtLeast n E ex' l a b) : AtLeast n E ex l a b := by
  induction d with
  | refl hs hx => exact .refl hs (h _ hx)
  | edge me le ha _ _ ih₁ ih₂ => exact .edge me le (h _ ha) ih₁ ih₂

/-- Fewer edges derive no more. -/
theorem sub {E' : List Edge} (h : ∀ e ∈ E', e ∈ E) {a b : Node} (d : AtLeast n E' ex l a b) :
    AtLeast n E ex l a b := by
  induction d with
  | refl hs hx => exact .refl hs hx
  | edge me le ha _ _ ih₁ ih₂ => exact .edge (h _ me) le ha ih₁ ih₂

/-- A derivation, read as standing in a graph with the same delegations: no
exclusions, at `Relay`. -/
theorem standing {G : List Edge} (hG : ∀ e ∈ E, ∃ g ∈ G, g.1 = e.1) {a b : Node}
    (d : AtLeast n E ex l a b) : AtLeast n G (fun _ => false) .relay a b := by
  induction d with
  | refl hs _ => exact .refl hs rfl
  | @edge e _ me _ _ _ _ ih₁ ih₂ =>
    obtain ⟨g, mg, hg⟩ := hG e me
    have := AtLeast.edge (E := G) (ex := fun _ => false) (l := .relay) (e := g) mg
      (Power.relay_le _) rfl (hg ▸ ih₁) (hg ▸ ih₂)
    rwa [hg] at this

/-- _A route never needs its own edge._ A derivation that uses `c` contains a
derivation of `c`'s subject to its issuer, which is one without `c` or contains
another; either way there is one without `c`. -/
theorem avoid (c : Delegation) {a b : Node} (d : AtLeast n E ex l a b) :
    AtLeast n (E.filter (·.1 ≠ c)) ex l a b ∨
      AtLeast n (E.filter (·.1 ≠ c)) ex l c.subject c.issuer := by
  induction d with
  | refl hs hx => exact .inl (.refl hs hx)
  | @edge e _ me le ha _ _ ih₁ ih₂ =>
    by_cases hc : e.1 = c
    · subst hc
      exact .inr (ih₂.elim id id)
    · rcases ih₁ with ih₁ | ih₁
      · rcases ih₂ with ih₂ | ih₂
        · exact .inl (.edge (List.mem_filter.mpr ⟨me, by simpa using hc⟩) le ha ih₁ ih₂)
        · exact .inr ih₂
      · exact .inr ih₁

/-- Exclusions that agree on every node standing over the root derive the
same. `G` is a graph every edge of `E` is in, at least by its delegation. -/
theorem swap {G : List Edge} (hG : ∀ e ∈ E, ∃ g ∈ G, g.1 = e.1) {ex' : Node → Bool} {r : Node}
    (agree : ∀ x, AtLeast n G (fun _ => false) .relay r x → ex' x = ex x) {a b : Node}
    (root : AtLeast n G (fun _ => false) .relay r a) (d : AtLeast n E ex l a b) :
    AtLeast n E ex' l a b := by
  induction d with
  | refl hs hx => exact .refl hs (by rw [agree _ root]; exact hx)
  | @edge e s me le ha d₁ d₂ ih₁ ih₂ =>
    have whole : AtLeast n E ex l s e.1.audience := .edge me le ha d₁ d₂
    have at_sub := root.trans (d₁.standing hG)
    exact .edge me le (by rw [agree _ (root.trans (whole.standing hG))]; exact ha)
      (ih₁ root) (ih₂ at_sub)

end AtLeast

/-- A derivation from `a` to `b` whose tree contains `x`: as its root, as the
audience of an edge it applies, or inside either feed. -/
inductive Through (n : Nat) (E : List Edge) (ex : Node → Bool) (l : Power) (x : Node) :
    Node → Node → Prop
  | root {a : Node} : a = x → a < n → ex a = false → Through n E ex l x a a
  | stop {e : Edge} {a : Node} :
      e ∈ E → l ≤ e.2 → ex e.1.audience = false →
      AtLeast n E ex l a e.1.subject → AtLeast n E ex l e.1.subject e.1.issuer →
      e.1.audience = x → Through n E ex l x a e.1.audience
  | left {e : Edge} {a : Node} :
      e ∈ E → l ≤ e.2 → ex e.1.audience = false →
      Through n E ex l x a e.1.subject → AtLeast n E ex l e.1.subject e.1.issuer →
      Through n E ex l x a e.1.audience
  | right {e : Edge} {a : Node} :
      e ∈ E → l ≤ e.2 → ex e.1.audience = false →
      AtLeast n E ex l a e.1.subject → Through n E ex l x e.1.subject e.1.issuer →
      Through n E ex l x a e.1.audience

namespace Through

variable {n : Nat} {E : List Edge} {ex : Node → Bool} {l : Power} {x : Node}

/-- A derivation through `x` is a derivation. -/
theorem atLeast {a b : Node} (t : Through n E ex l x a b) : AtLeast n E ex l a b := by
  induction t with
  | root _ hs hx => exact .refl hs hx
  | stop me le ha d₁ d₂ _ => exact .edge me le ha d₁ d₂
  | left me le ha _ d₂ ih => exact .edge me le ha ih d₂
  | right me le ha d₁ _ ih => exact .edge me le ha d₁ ih

/-- A node on a route stands over the route's root. -/
theorem stands {a b : Node} (t : Through n E ex l x a b) : AtLeast n E ex l a x := by
  induction t with
  | root e hs hx => exact e ▸ .refl hs hx
  | stop me le ha d₁ d₂ e => exact e ▸ .edge me le ha d₁ d₂
  | left _ _ _ _ _ ih => exact ih
  | right _ _ _ d₁ _ ih => exact d₁.trans ih

/-- A route, read as one in a graph with the same delegations: no exclusions,
at `Relay`. -/
theorem standing {G : List Edge} (hG : ∀ e ∈ E, ∃ g ∈ G, g.1 = e.1) {a b : Node}
    (t : Through n E ex l x a b) : Through n G (fun _ => false) .relay x a b := by
  induction t with
  | root e hs _ => exact .root e hs rfl
  | @stop e _ me _ _ d₁ d₂ ex' =>
    obtain ⟨g, mg, hg⟩ := hG e me
    have := Through.stop (n := n) (E := G) (ex := fun _ => false) (l := .relay) (x := x) (e := g)
      mg (Power.relay_le _) rfl (hg ▸ d₁.standing hG) (hg ▸ d₂.standing hG) (hg ▸ ex')
    rwa [hg] at this
  | @left e _ me _ _ _ d₂ ih =>
    obtain ⟨g, mg, hg⟩ := hG e me
    have := Through.left (n := n) (E := G) (ex := fun _ => false) (l := .relay) (x := x) (e := g)
      mg (Power.relay_le _) rfl (hg ▸ ih) (hg ▸ d₂.standing hG)
    rwa [hg] at this
  | @right e _ me _ _ d₁ _ ih =>
    obtain ⟨g, mg, hg⟩ := hG e me
    have := Through.right (n := n) (E := G) (ex := fun _ => false) (l := .relay) (x := x) (e := g)
      mg (Power.relay_le _) rfl (hg ▸ d₁.standing hG) (hg ▸ ih)
    rwa [hg] at this

end Through

namespace AtLeast

variable {n : Nat} {E : List Edge} {ex : Node → Bool} {l : Power}

/-- Exclusions that agree on every node of some route derive the same. -/
theorem swap_route {ex' : Node → Bool} {a b : Node} (d : AtLeast n E ex l a b)
    (agree : ∀ x, Through n E ex l x a b → ex' x = ex x) : AtLeast n E ex' l a b := by
  induction d with
  | refl hs hx => exact .refl hs (by rw [agree _ (.root rfl hs hx)]; exact hx)
  | edge me le ha d₁ d₂ ih₁ ih₂ =>
    exact .edge me le (by rw [agree _ (.stop me le ha d₁ d₂ rfl)]; exact ha)
      (ih₁ fun x t => agree x (.left me le ha t d₂))
      (ih₂ fun x t => agree x (.right me le ha d₁ t))

end AtLeast

/-- Derivations rooted inside a smaller universe that holds every edge stay
inside it. -/
theorem AtLeast.shrink {n m : Nat} {E : List Edge} {ex : Node → Bool} {l : Power}
    (hE : EdgesWithin m E) {a b : Node} (d : AtLeast n E ex l a b) (ha : a < m) :
    AtLeast m E ex l a b := by
  induction d with
  | refl _ hx => exact .refl ha hx
  | edge me le hau _ _ ih₁ ih₂ => exact .edge me le hau (ih₁ ha) (ih₂ (hE _ me).2.2)

/-- So do routes. -/
theorem Through.shrink {n m : Nat} {E : List Edge} {ex : Node → Bool} {l : Power} {x : Node}
    (hE : EdgesWithin m E) {a b : Node} (t : Through n E ex l x a b) (ha : a < m) :
    Through m E ex l x a b := by
  induction t with
  | root e _ hx => exact .root e ha hx
  | stop me le hau d₁ d₂ e => exact .stop me le hau (d₁.shrink hE ha) (d₂.shrink hE (hE _ me).2.2) e
  | left me le hau _ d₂ ih => exact .left me le hau (ih ha) (d₂.shrink hE (hE _ me).2.2)
  | right me le hau d₁ _ ih => exact .right me le hau (d₁.shrink hE ha) (ih (hE _ me).2.2)

/-! ## The bound -/

/-- A universe that holds the size and every node a certificate names holds
the set's. -/
theorem CertSet.bound_le_of (S : CertSet) {N : Nat} (hs : S.size ≤ N)
    (hd : ∀ d ∈ S.delegations, d.issuer < N ∧ d.audience < N ∧ d.subject < N)
    (hr : ∀ r ∈ S.revocations, r.issuer < N) : S.bound ≤ N := by
  apply foldl_bound_le N _ _ hs
  intro x mx
  simp only [List.mem_append, List.mem_flatMap, List.mem_map, List.mem_cons,
    List.not_mem_nil, or_false] at mx
  rcases mx with ⟨d, md, rfl | rfl | rfl⟩ | ⟨r, mr, rfl⟩
  · exact (hd d md).1
  · exact (hd d md).2.1
  · exact (hd d md).2.2
  · exact hr r mr

/-- A revocation by a node of the universe keeps the universe. -/
theorem CertSet.bound_add_revocation (S : CertSet) {r : Revocation} (hr : r.issuer < S.bound) :
    (S.add [] [r]).bound = S.bound := by
  apply Nat.le_antisymm
  · apply CertSet.bound_le_of _ (foldl_bound_ge_init _ _)
    · intro d md
      simp only [CertSet.add, List.append_nil] at md
      exact S.delegation_within md
    · intro r' mr
      simp only [CertSet.add, List.mem_append, List.mem_cons, List.not_mem_nil,
        or_false] at mr
      rcases mr with mr | rfl
      · exact S.revoker_within mr
      · exact hr
  · apply CertSet.bound_le_of _ (foldl_bound_ge_init _ _)
    · intro d md
      exact (S.add [] [r]).delegation_within (by simpa [CertSet.add] using md)
    · intro r' mr
      exact (S.add [] [r]).revoker_within (by simp [CertSet.add, mr])

/-- Agreeing at every threshold is being equal. -/
theorem eq_of_reaching {a b : Option Power} (h : ∀ l, Reaching l a ↔ Reaching l b) : a = b := by
  cases a with
  | none =>
    cases b with
    | none => rfl
    | some q =>
      have := (h .relay).mpr (reaching_some.mpr (Power.relay_le q))
      simp [Reaching, height] at this
  | some p =>
    cases b with
    | none =>
      have := (h .relay).mp (reaching_some.mpr (Power.relay_le p))
      simp [Reaching, height] at this
    | some q =>
      have pq := reaching_some.mp ((h p).mp (reaching_some.mpr (Power.le_refl p)))
      have qp := reaching_some.mp ((h q).mpr (reaching_some.mpr (Power.le_refl q)))
      rw [Power.le_iff] at pq qp
      exact congrArg some (Power.rank_injective (by omega))

/-! ## One more revocation, from below -/

section
variable (S : CertSet) (h : Delegation) (k : Node)

/-- The live edges of `S` at full power, `h` aside: where a route for `h` can
run. -/
abbrev liveWithout : List Edge :=
  ((evaluate S).live.filter (· ≠ h)).map fun d => (d, d.power)

/-- `k`'s admin reach holds no node that stands over `h`'s subject through
the live edges, `h` aside: `h` lies above it. -/
def Above : Prop :=
  ∀ x : Nat, adminReach (reaches S) k x = true →
    (level S.bound (liveWithout S h) fun _ => false).get h.subject x = none

/-- `k`'s admin reach holds no node on any route from `h`'s subject to its
issuer through the live edges, `h` aside, except one exempt from `k`'s
revocation: `h`'s routes run clear of it. -/
def OffRoute : Prop :=
  ∀ x : Nat, adminReach (reaches S) k x = true → exempt h k x = false →
    ¬Through S.bound (liveWithout S h) (fun _ => false) .relay x h.subject h.issuer

/-- `k`'s revocation of `h` takes no route away from `h`: over any live edges,
whatever grounds `h` without it still grounds `h` with it. Every theorem of
this file that says a revocation is inert reduces to this. -/
def Clear : Prop :=
  ∀ {E : List Edge}, (∀ e ∈ E, e.1 ∈ (evaluate S).live) → ∀ l,
    AtLeast S.bound E (covered S.revocations (reaches S) h) l h.subject h.issuer →
      AtLeast S.bound E (fun x => covered S.revocations (reaches S) h x ||
        (adminReach (reaches S) k x && !exempt h k x)) l h.subject h.issuer

variable {S h k}

/-- A revocation off every route takes none away. -/
theorem OffRoute.clear (off : OffRoute S h k) : Clear S h k := by
  intro E hE l d
  have d' : AtLeast S.bound (E.filter (·.1 ≠ h)) (covered S.revocations (reaches S) h) l
      h.subject h.issuer := (d.avoid h).elim id id
  have hG : ∀ e ∈ E.filter (·.1 ≠ h), ∃ g ∈ liveWithout S h, g.1 = e.1 := by
    intro e me
    obtain ⟨me, ne⟩ := List.mem_filter.mp me
    exact ⟨(e.1, e.1.power), List.mem_map_of_mem
      (List.mem_filter.mpr ⟨hE e me, by simpa using ne⟩), rfl⟩
  refine AtLeast.sub (fun e me => (List.mem_filter.mp me).1) (d'.swap_route fun x t => ?_)
  cases ar : adminReach (reaches S) k x
  · simp
  · cases ex : exempt h k x
    · exact absurd (t.standing hG) (off x ar ex)
    · simp

variable (mh : h ∈ S.delegations) (ka : k ≠ h.audience)
  (hk : k < S.bound) (clear : Clear S h k)

/-- The set with `k`'s revocation of `h`. -/
abbrev revoked (S : CertSet) (h : Delegation) (k : Node) : CertSet :=
  S.add [] [{ issuer := k, revoke := h }]

include hk in
/-- A revoker inside the universe keeps it. -/
theorem revoked_bound : (revoked S h k).bound = S.bound := S.bound_add_revocation hk

/-- A revocation adds no delegation. -/
theorem revoked_delegations : (revoked S h k).delegations = S.delegations := by
  simp [CertSet.add]

include hk in
/-- Stratum 1 ignores revocations, so the positive graph is unchanged. -/
theorem revoked_reaches : reaches (revoked S h k) = reaches S := by
  simp only [reaches, revoked_bound hk, revoked_delegations]

/-- The revocation is not by the audience, so audience revocations stand as
they were. -/
theorem revoked_revokedByAudience (ka : k ≠ h.audience) (c : Delegation) :
    (revoked S h k).ground.revokedByAudience c = S.ground.revokedByAudience c := by
  simp only [Ground.revokedByAudience, CertSet.ground, CertSet.add, List.any_append,
    List.any_cons, List.any_nil, Bool.or_false]
  have : (h == c && k == c.audience) = false := by
    cases hc : (h == c) with
    | false => rfl
    | true =>
      have := beq_iff_eq.mp hc
      subst this
      simpa using ka
  rw [this, Bool.or_false]

include mh hk clear in
/-- _The heart of seniority._ Grounding any delegation of the set over edges
of the set gives the same level with `k`'s revocation of `h` as without. -/
theorem revoked_grounded {E : List Edge} (hE : ∀ e ∈ E, e.1 ∈ (evaluate S).live)
    {c : Delegation} (mc : c ∈ S.delegations) :
    (revoked S h k).ground.grounded E c = S.ground.grounded E c := by
  simp only [Ground.grounded, CertSet.ground, revoked_bound hk, revoked_reaches hk]
  have cov : covered (revoked S h k).revocations (reaches S) c =
      fun x => covered S.revocations (reaches S) c x ||
        (h == c && adminReach (reaches S) k x && !exempt c k x) := by
    funext x
    simp [covered, CertSet.add, List.any_append]
  rw [cov]
  by_cases hc : h = c
  · subst hc
    have inS : ∀ {d}, d ∈ (evaluate S).live → d ∈ S.delegations := fun m =>
      mem_of_eraseDups S (S.ground.live_subset _ m)
    have within := within_of_subset S fun e me => inS (hE e me)
    have hs := (S.delegation_within mh)
    apply eq_of_reaching
    intro l
    rw [level_iff_atLeast within, level_iff_atLeast within]
    simp only [beq_self_eq_true, Bool.true_and]
    constructor
    · exact AtLeast.fewer fun x e => by simp only [Bool.or_eq_false_iff] at e; exact e.1
    · exact clear hE l
  · have : (h == c) = false := by simpa using hc
    simp only [this, Bool.false_and, Bool.or_false]


include mh ka hk clear in
/-- The live set is the same with the revocation. -/
theorem revoked_live :
    (revoked S h k).ground.live S.delegations.eraseDups = S.ground.live S.delegations.eraseDups := by
  have hg : S.ground.Stricter (revoked S h k).ground :=
    MoreRevocations.ground ⟨revoked_delegations, fun r m => by simp [CertSet.add, m]⟩
      (revoked_bound hk)
  apply iterate_congr _ _ (fun L => ∀ d ∈ L, d ∈ (evaluate S).live)
  · intro L hL d md
    rw [← revoked_delegations (h := h) (k := k)] at md
    exact Ground.liveStep_within hg _ hL (by rwa [revoked_delegations] at md)
  · intro L hL
    apply List.filter_congr
    intro c mc
    simp only [revoked_revokedByAudience ka]
    rw [revoked_grounded mh hk clear (fun e me => by
      obtain ⟨d, md, rfl⟩ := List.mem_map.mp me; exact hL d md) (mem_of_eraseDups S mc)]
  · exact fun _ m => absurd m List.not_mem_nil

include mh hk clear in
/-- The caps are the same with the revocation. -/
theorem revoked_caps {live : List Delegation} (hl : ∀ d ∈ live, d ∈ (evaluate S).live) :
    (revoked S h k).ground.caps S.delegations.eraseDups live =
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
    rw [revoked_grounded mh hk clear (fun e' me' => by
      obtain ⟨⟨d, c⟩, mc, rfl⟩ := List.mem_map.mp me'
      exact hl d (List.contains_iff_mem.mp (List.mem_filter.mp mc).2)) (hc e me)]
  · intro e me
    obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
    exact mem_of_eraseDups S md

include mh ka hk clear in
/-- A revocation that takes no route away is inert, over one universe. -/
theorem revocation_is_inert_of_clear_at :
    (evaluate (revoked S h k)).live = (evaluate S).live ∧
      ∀ s a, (evaluate (revoked S h k)).power s a = (evaluate S).power s a := by
  refine ⟨?_, fun s a => ?_⟩
  · rw [evaluate_live, evaluate_live, revoked_delegations]
    exact revoked_live mh ka hk clear
  · simp only [Evaluation.power]
    split
    · rfl
    · rw [evaluate_levels', evaluate_levels', revoked_delegations, revoked_live mh ka hk clear,
        revoked_caps mh hk clear
          (live := S.ground.live S.delegations.eraseDups) (fun _ m => m)]
      rw [show (revoked S h k).ground.n = S.ground.n from revoked_bound hk]

end

/-! ## Any revoker -/

section
variable {S : CertSet} {h : Delegation} {k : Node}

/-- A revoker that stands over nothing on a route stands over nothing on one
it could reach only through a node that stands over the subject: `Above`
is the coarser hypothesis. -/
theorem Above.offRoute (above : Above S h k) : OffRoute S h k := by
  intro x ar _ t
  have := level_of_atLeast (within_of_subset S fun e me => by
      obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
      exact mem_of_eraseDups S (S.ground.live_subset _ (List.mem_filter.mp md).1)) t.stands
  rw [above x ar] at this
  simp [Reaching, height] at this

/-- Widening carries the hypothesis: it changes no admin reach and no live
set, and a route from inside the universe stays inside it. -/
theorem OffRoute.widen {N : Nat} (hN : S.bound ≤ N) (mh : h ∈ S.delegations)
    (off : OffRoute S h k) : OffRoute (S.widen N) h k := by
  intro x ar ex t
  rw [adminReach_widen S hN] at ar
  have hE : EdgesWithin S.bound (liveWithout S h) := within_of_subset S fun e me => by
    obtain ⟨d, md, rfl⟩ := List.mem_map.mp me
    exact mem_of_eraseDups S (S.ground.live_subset _ (List.mem_filter.mp md).1)
  simp only [liveWithout, evaluate_widen_live S hN, S.bound_widen hN] at t
  exact off x ar ex (t.shrink hE (S.delegation_within mh).2.2)

/-- _A revocation that takes no route away is inert,_ on any set: it changes
no live set and no power. It suffices that it takes none away in every wider
universe. -/
theorem revocation_is_inert_of_clear (mh : h ∈ S.delegations) (ka : k ≠ h.audience)
    (clear : ∀ N, S.bound ≤ N → Clear (S.widen N) h k) :
    (evaluate (revoked S h k)).live = (evaluate S).live ∧
      ∀ s a, (evaluate (revoked S h k)).power s a = (evaluate S).power s a := by
  let N := max S.bound (k + 1)
  have hS : S.bound ≤ N := Nat.le_max_left _ _
  have kN : k < N := Nat.lt_of_lt_of_le (Nat.lt_succ_self k) (Nat.le_max_right _ _)
  have hk : k < (S.widen N).bound := by rw [S.bound_widen hS]; exact kN
  have hR : (revoked S h k).bound ≤ N := by
    apply CertSet.bound_le_of (revoked S h k)
      (show S.size ≤ N from Nat.le_trans (foldl_bound_ge_init _ _) hS)
    · intro d md
      have := S.delegation_within (by simpa [CertSet.add] using md)
      exact ⟨Nat.lt_of_lt_of_le this.1 hS, Nat.lt_of_lt_of_le this.2.1 hS,
        Nat.lt_of_lt_of_le this.2.2 hS⟩
    · intro r mr
      simp only [CertSet.add, List.mem_append, List.mem_cons, List.not_mem_nil,
        or_false] at mr
      rcases mr with mr | rfl
      · exact Nat.lt_of_lt_of_le (S.revoker_within mr) hS
      · exact kN
  have same : (revoked S h k).widen N = revoked (S.widen N) h k := rfl
  obtain ⟨live, power⟩ := revocation_is_inert_of_clear_at (S := S.widen N) mh ka hk
    (clear N hS)
  refine ⟨?_, fun s a => ?_⟩
  · rw [← evaluate_widen_live _ hR, same, live, evaluate_widen_live S hS]
  · rw [← evaluate_widen _ hR, same, power, evaluate_widen S hS]

/-- _Seniority needs no rule._ If no node in `k`'s admin reach lies on a route
from `h`'s subject to its issuer through the live edges, `h` aside, except an
Admin delegation's exempt subject, then `k`'s revocation of `h`, if `k` is
not its audience, changes no live set and no power. Revocation by the issuer
needs no exception: an issuer that does not stand over the subject without
`h` is one whose `h` was never grounded. -/
theorem revocation_off_route_is_inert (mh : h ∈ S.delegations) (ka : k ≠ h.audience)
    (off : OffRoute S h k) :
    (evaluate (revoked S h k)).live = (evaluate S).live ∧
      ∀ s a, (evaluate (revoked S h k)).power s a = (evaluate S).power s a :=
  revocation_is_inert_of_clear mh ka fun _ hS => (off.widen hS mh).clear

/-- The coarser form: if no node in `k`'s admin reach stands over `h`'s
subject through the live edges, `h` aside, the revocation is inert. -/
theorem revocation_from_below_is_inert (mh : h ∈ S.delegations) (ka : k ≠ h.audience)
    (above : Above S h k) :
    (evaluate (revoked S h k)).live = (evaluate S).live ∧
      ∀ s a, (evaluate (revoked S h k)).power s a = (evaluate S).power s a :=
  revocation_off_route_is_inert mh ka above.offRoute

end

/-! ## A decision procedure for the hypothesis -/

/-- `Above`, checked over the universe: outside it nobody stands over
anything. -/
def aboveCheck (S : CertSet) (h : Delegation) (k : Node) : Bool :=
  (List.range S.bound).all fun x =>
    !adminReach (reaches S) k x || ((level S.bound (liveWithout S h) fun _ => false).get h.subject x).isNone

/-- `aboveCheck` decides `Above`. -/
theorem above_of_check {S : CertSet} {h : Delegation} {k : Node} (c : aboveCheck S h k = true) :
    Above S h k := by
  intro x ar
  by_cases hx : x < S.bound
  · have := List.all_eq_true.mp c x (List.mem_range.mpr hx)
    simp only [ar, Bool.not_true, Bool.false_or, Option.isNone_iff_eq_none] at this
    exact this
  · exact level_out (.inr (Nat.le_of_not_lt hx))

end Keyline
