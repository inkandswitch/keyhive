import Refinement.Issuers

/-!
# Caps against the model

Stratum 2 keeps one level per edge. `edgesAt` reads such a list as the model's
edges, and `searched_iff` says what a search over it finds: the model's
derivations over those edges.

`SoundAt` and `ClosedAt` state, edge by edge, what
`formal/lean/Keyline/Proof/Shortcuts.lean` asks of a list of edges. Both are per
index, as two edges may stand for equal delegations.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement Keyline.Threshold

namespace keyline_kernel

/-- The power a level from 1 to 4 stands for. -/
def powerOf : Nat → Power
  | 0 | 1 => .relay
  | 2 => .read
  | 3 => .edit
  | _ => .admin

/-- `powerOf` undoes the encoding. -/
theorem rank_powerOf {n : Nat} (h1 : 1 ≤ n) (h4 : n ≤ 4) : (powerOf n).rank + 1 = n := by
  have : n = 1 ∨ n = 2 ∨ n = 3 ∨ n = 4 := by omega
  rcases this with rfl | rfl | rfl | rfl <;> rfl

/-- The edges a list of caps leaves usable, as the model's: each delegation with a
cap above 0, at that cap. -/
def edgesAt (S : CertSet) (caps : List U8) : List Keyline.Edge :=
  (List.range S.delegations.length).filterMap fun i =>
    if cap caps i = 0 then none else S.delegations[i]?.map fun h => (h, powerOf (cap caps i))

/-- An edge is usable exactly when some index of its delegation has a cap. -/
theorem mem_edgesAt {S : CertSet} {caps : List U8} {h : Delegation} {p : Power} :
    (h, p) ∈ edgesAt S caps ↔
      ∃ i : Nat, S.delegations[i]? = some h ∧ cap caps i ≠ 0 ∧ powerOf (cap caps i) = p := by
  unfold edgesAt
  rw [List.mem_filterMap]
  constructor
  · rintro ⟨i, _, hi⟩
    split at hi
    · cases hi
    · rename_i c
      obtain ⟨d, hd, e⟩ := Option.map_eq_some_iff.mp hi
      cases e
      exact ⟨i, hd, c, rfl⟩
  · rintro ⟨i, hi, c, rfl⟩
    refine ⟨i, List.mem_range.mpr (List.getElem?_eq_some_iff.mp hi).1, ?_⟩
    rw [ite_eq_right c, hi]; rfl

/-- What every pass of stratum 2 assumes. The graph is as `State` keeps it, and its
edges are the delegations of `S`, index for index; every node of the graph is one
that `S` names; and a search's queues fit in memory. -/
structure Stands (g : eval.Graph) (S : CertSet) : Prop where
  wf : GraphWf g
  length : S.delegations.length = g.edges.val.length
  names : ∀ (i : Nat) e h, g.edges.val[i]? = some e → S.delegations[i]? = some h → Names e h
  size : g.about.val.length ≤ S.bound
  room : 1 + g.edges.val.length + standings g (List.replicate g.about.val.length false)
    (g.edges.val.map (·.power)) ≤ Usize.max

/-- One cap per edge, each within the edge's power. -/
structure CapsIn (g : eval.Graph) (caps : List U8) : Prop where
  len : caps.length = g.edges.val.length
  le : ∀ (i : Nat) e, g.edges.val[i]? = some e → cap caps i ≤ e.power.val

/-- A derivation stays one with more edges at its level and fewer nodes
excluded. -/
theorem Derives.widen {g : eval.Graph} {ex ex' : List Bool} {caps caps' : List U8} {l s x : Nat}
    (hc : ∀ h, l ≤ cap caps h → l ≤ cap caps' h)
    (hx : ∀ y, flag ex y = false → flag ex' y = false) (d : Derives g ex caps l s x) :
    Derives g ex' caps' l s x := by
  induction d with
  | refl hs h => exact .refl hs (hx _ h)
  | edge he le ha _ _ ih₁ ih₂ => exact .edge he (hc _ le) (hx _ ha) ih₁ ih₂

section
variable {g : eval.Graph} {S : CertSet}

/-- Every edge stands for a delegation. -/
theorem Stands.delegation (st : Stands g S) {i : Nat} {e : eval.Edge}
    (he : g.edges.val[i]? = some e) : ∃ h, S.delegations[i]? = some h ∧ Names e h := by
  have hi := (List.getElem?_eq_some_iff.mp he).1
  rw [← st.length] at hi
  have hh := List.getElem?_eq_getElem hi
  exact ⟨_, hh, st.names i e _ he hh⟩

/-- Every delegation has an edge. -/
theorem Stands.edge (st : Stands g S) {i : Nat} {h : Delegation}
    (hh : S.delegations[i]? = some h) : ∃ e, g.edges.val[i]? = some e ∧ Names e h := by
  have hi := (List.getElem?_eq_some_iff.mp hh).1
  rw [st.length] at hi
  have he := List.getElem?_eq_getElem hi
  exact ⟨_, he, st.names i _ h he hh⟩

/-- An edge's power is its delegation's. -/
theorem Names.power_eq {e : eval.Edge} {h : Delegation} (n : Names e h) :
    e.power.val = h.power.rank + 1 := by rw [n.power]; rfl

/-- No cap is above Admin. -/
theorem CapsIn.le_admin {caps : List U8} (c : CapsIn g caps) (st : Stands g S) (i : Nat) :
    cap caps i ≤ 4 := by
  rcases Nat.lt_or_ge i g.edges.val.length with hi | hi
  · have he := List.getElem?_eq_getElem hi
    obtain ⟨h, _, hn⟩ := st.delegation he
    have := c.le i _ he
    have := hn.power_eq
    have := h.power.rank_le
    omega
  · rw [cap_out (by rw [c.len]; exact hi)]; omega

/-- A search over any caps within the edges' powers has room, as it derives no
more than the positive graph holds. -/
theorem CapsIn.search {caps : List U8} (c : CapsIn g caps) (st : Stands g S) {ex : List Bool}
    (hx : ex.length = g.about.val.length) {roots : List eval.Node}
    (hr : ∀ r ∈ roots, r.val < g.about.val.length) : SearchInput g roots ex caps := by
  refine ⟨st.wf, hr, hx, c.len, Nat.le_trans (Nat.add_le_add_left ?_ _) st.room⟩
  classical
  unfold standings
  apply Finset.sum_le_sum
  intro s _
  apply Finset.card_le_card
  intro x hx
  rw [Finset.mem_filter] at hx ⊢
  refine ⟨hx.1, hx.2.widen (fun h hc => ?_) fun y _ => flag_replicate _ y⟩
  rcases Nat.lt_or_ge h g.edges.val.length with hh | hh
  · have := c.le h _ (List.getElem?_eq_getElem hh)
    have e : cap (g.edges.val.map (·.power)) h = g.edges.val[h].power.val := by simp [cap, hh]
    omega
  · rw [cap_out (by rw [c.len]; exact hh)] at hc; omega

/-- A list of caps stands for `edgesAt`. -/
theorem CapsIn.links {caps : List U8} (c : CapsIn g caps) (st : Stands g S) {ex : List Bool}
    {exM : Keyline.Node → Bool} (hf : ∀ x < g.about.val.length, flag ex x = exM x) :
    Links g ex caps S.bound (edgesAt S caps) exM := by
  refine ⟨st.size, within_of_subset S fun q mq => ?_, fun h e l he hl => ?_, fun q mq => ?_, hf⟩
  · obtain ⟨i, hi, _⟩ := mem_edgesAt.mp (show (q.1, q.2) ∈ _ from mq)
    exact List.mem_of_getElem? hi
  · obtain ⟨d, hd, hn⟩ := st.delegation he
    refine ⟨(d, _), mem_edgesAt.mpr ⟨h, hd, by omega, rfl⟩, ?_, hn⟩
    have := rank_powerOf (n := cap caps h) (by omega) (c.le_admin st h)
    rw [Power.le_iff]; simp only; omega
  · obtain ⟨i, hi, h0, hp⟩ := mem_edgesAt.mp (show (q.1, q.2) ∈ _ from mq)
    obtain ⟨e, he, hn⟩ := st.edge hi
    refine ⟨i, e, he, hn, ?_⟩
    rw [← hp, rank_powerOf (by omega) (c.le_admin st i)]

/-- _What a search finds over a list of caps_ is what the model derives over the
edges it stands for. -/
theorem CapsIn.derives_iff {caps : List U8} (c : CapsIn g caps) (st : Stands g S) {ex : List Bool}
    {exM : Keyline.Node → Bool} (hf : ∀ x < g.about.val.length, flag ex x = exM x) {l : Power}
    {s x : Nat} (hs : s < g.about.val.length) :
    Derives g ex caps (l.rank + 1) s x ↔ AtLeast S.bound (edgesAt S caps) exM l s x :=
  ⟨(c.links st hf).atLeast st.wf, (c.links st hf).derives st.wf hs⟩

/-- The row of a root holds exactly the levels derivable from it. -/
theorem Found.root_iff {ex : List Bool} {caps : List U8} {roots : List eval.Node}
    {rows : List (alloc.vec.Vec eval.Entry)} (f : Found g ex caps roots rows) {r : eval.Node}
    (mr : r ∈ roots) {l x : Nat} (h1 : 1 ≤ l) (h4 : l ≤ 4) :
    l ≤ lev (row rows r.val) x ↔ Derives g ex caps l r.val x :=
  ⟨f.sound _ l x h1, f.complete r mr _ (.inl rfl) l x h1 h4⟩

/-! ## Sound and closed, edge by edge -/

/-- Each covered edge with a cap of `l` or more conveys `l` in the model. -/
def SoundAt (S : CertSet) (caps : List U8) (l : Power) : Prop :=
  ∀ (i : Nat) h, S.delegations[i]? = some h → l.rank + 1 ≤ cap caps i → touched S h = true →
    Conveys S h l

/-- Each edge that its audience did not revoke, and with a route at `l` in its own
context, has a cap of `l` or more. -/
def ClosedAt (S : CertSet) (caps : List U8) (l : Power) : Prop :=
  ∀ (i : Nat) h, S.delegations[i]? = some h → S.ground.revokedByAudience h = false →
    l ≤ h.power → AtLeast S.bound (edgesAt S caps) (vctx S h) l h.subject h.issuer →
    l.rank + 1 ≤ cap caps i

/-- `SoundAt` is `Sound`. -/
theorem SoundAt.sound {caps : List U8} {l : Power} (so : SoundAt S caps l) (c : CapsIn g caps)
    (st : Stands g S) : Sound S (edgesAt S caps) l := by
  intro q mq le
  obtain ⟨i, hi, h0, hp⟩ := mem_edgesAt.mp (show (q.1, q.2) ∈ _ from mq)
  have hr := rank_powerOf (n := cap caps i) (by omega) (c.le_admin st i)
  rw [Power.le_iff, ← hp] at le
  obtain ⟨e, he, hn⟩ := st.edge hi
  have := c.le i e he
  have := hn.power_eq
  exact ⟨List.mem_of_getElem? hi, (Power.le_iff _ _).mpr (by omega), so i _ hi (by omega)⟩

/-- `ClosedAt` is `Closed`. -/
theorem ClosedAt.closed {caps : List U8} {l : Power} (cl : ClosedAt S caps l) (c : CapsIn g caps)
    (st : Stands g S) : Closed S (edgesAt S caps) l := by
  intro h mh na lp d
  obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp mh
  have hh := List.getElem?_eq_getElem hi
  have := cl i _ hh na lp d
  refine ⟨_, mem_edgesAt.mpr ⟨i, hh, by omega, rfl⟩, ?_⟩
  have := rank_powerOf (n := cap caps i) (by omega) (c.le_admin st i)
  rw [Power.le_iff]; omega

/-- _An edge conveys no level that a sound search does not justify._ If a search
over sound caps, avoiding what is covered for `h`, gives `h`'s issuer the level
`l`, then `h` conveys `l`. -/
theorem SoundAt.conveys {caps : List U8} {l : Power} (so : SoundAt S caps l) (c : CapsIn g caps)
    (st : Stands g S) {h : Delegation} (mh : h ∈ S.delegations)
    (na : S.ground.revokedByAudience h = false) (lp : l ≤ h.power)
    (d : AtLeast S.bound (edgesAt S caps) (vctx S h) l h.subject h.issuer) : Conveys S h l :=
  conveys_of_route mh na lp (atLeast_final (so.sound c st) d)

/-- At a level where the caps are closed, every edge that conveys it has it. -/
theorem ClosedAt.cap {caps : List U8} {l : Power} (cl : ClosedAt S caps l) (c : CapsIn g caps)
    (st : Stands g S) {i : Nat} {h : Delegation} (hh : S.delegations[i]? = some h)
    (k : Conveys S h l) : l.rank + 1 ≤ keyline_kernel.cap caps i :=
  cl i h hh k.audience k.within.2 (route_of_closed (cl.closed c st) k)

/-- A covered edge that conveys anything is in the context that excludes what is
covered for it. -/
theorem Covers.grouped {c : eval.Coverage} (cov : Covers g S c) {i : Nat} {h : Delegation}
    (hh : S.delegations[i]? = some h) (t : touched S h = true)
    (na : S.ground.revokedByAudience h = false) {E : List Keyline.Edge} {l : Power}
    (d : AtLeast S.bound E (vctx S h) l h.subject h.issuer) :
    Grouped c.contexts.val i (mask S g.about.val.length h) :=
  (cov.contexts i h _ hh).mpr ⟨t, na, d.stop, d.root.2, rfl⟩

end

end keyline_kernel
