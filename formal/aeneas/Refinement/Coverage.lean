import Refinement.Exclusion

/-!
# The coverage pass refines the model

A revocation of `h` by `k` _covers_ `k` and every node in `k`'s admin reach,
except `h`'s own subject when a third party revokes an Admin delegation. `h` is
live only if a route for it avoids every covered node.

`eval.coverage` runs before the live set is computed. It decides which revoked
delegations' covered nodes could be on a route at all, and groups the ones that
could still be live by their covered nodes, so that each group needs one search.
`eval.coverage.spec` is the claim that it decides both as the model does
(`Covers`). `Covers.unflagged` and `Covers.dead` say what the live set and caps
may then assume of an edge that is in no context.

The input must be well-formed (`Represents`) and stratum 1's rows must be right
(`Holds`). `State` and the search are what establish those; neither is proven
yet.
-/

open Aeneas Aeneas.Std Result

namespace keyline_kernel

open Keyline Keyline.Refinement

/-- Some context with exclusion set `ex` holds edge `i`. -/
def Grouped (cs : List eval.Context) (i : Nat) (ex : List Bool) : Prop :=
  ∃ c ∈ cs, c.excluded.val = ex ∧ ∃ e ∈ c.edges.val, e.val = i

/-- How many edges the contexts hold in all. -/
def held (cs : List eval.Context) : Nat := (cs.map (·.edges.val.length)).sum

/-- Appending a context adds the edges it holds. -/
theorem held_append {cs : List eval.Context} {c : eval.Context} :
    held (cs ++ [c]) = held cs + c.edges.val.length := by simp [held]

/-- No context holds more edges than all of them do. -/
theorem le_held {cs : List eval.Context} {c : eval.Context} (m : c ∈ cs) :
    c.edges.val.length ≤ held cs :=
  List.le_sum_of_mem (List.mem_map_of_mem (f := fun c : eval.Context => c.edges.val.length) m)

/-- Adding an edge to one context adds one to the total. -/
theorem held_set {c : eval.Context} : ∀ {cs : List eval.Context} {n : Nat} (hn : n < cs.length),
    c.edges.val.length = cs[n].edges.val.length + 1 → held (cs.set n c) = held cs + 1
  | _ :: _, 0, _, h => by simp [held] at h ⊢; omega
  | _ :: cs, n + 1, hn, h => by
    have := held_set (cs := cs) (n := n) (by simpa using hn) (by simpa using h)
    simp [held] at this ⊢; omega

/-- Appending a context adds that context's edges. -/
theorem grouped_append {cs : List eval.Context} {c : eval.Context} {i : Nat} {ex : List Bool} :
    Grouped (cs ++ [c]) i ex ↔
      Grouped cs i ex ∨ (c.excluded.val = ex ∧ ∃ e ∈ c.edges.val, e.val = i) := by
  simp only [Grouped, List.mem_append, List.mem_singleton]
  constructor
  · rintro ⟨d, md | rfl, h⟩
    · exact .inl ⟨d, md, h⟩
    · exact .inr h
  · rintro (⟨d, md, h⟩ | h)
    · exact ⟨d, .inl md, h⟩
    · exact ⟨c, .inr rfl, h⟩

/-- Adding an edge to one context adds that edge, under that context's exclusion
set, and nothing else. -/
theorem grouped_set {cs : List eval.Context} {n : Nat} (hn : n < cs.length) {c : eval.Context}
    {id : eval.EdgeId} (hex : c.excluded.val = cs[n].excluded.val)
    (hedges : c.edges.val = cs[n].edges.val ++ [id]) {i : Nat} {ex : List Bool} :
    Grouped (cs.set n c) i ex ↔ Grouped cs i ex ∨ (i = id.val ∧ ex = cs[n].excluded.val) := by
  constructor
  · rintro ⟨d, md, hd, e, me, he⟩
    obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp md
    rw [List.getElem_set] at hd me
    split at hd
    · rename_i e'; subst e'
      simp only [↓reduceIte, hedges, List.mem_append, List.mem_singleton] at me
      rw [hex] at hd
      rcases me with me | rfl
      · exact .inl ⟨_, List.getElem_mem hn, hd, e, me, he⟩
      · exact .inr ⟨he.symm, hd.symm⟩
    · rename_i ne
      rw [ite_eq_right ne] at me
      exact .inl ⟨_, List.getElem_mem _, hd, e, me, he⟩
  · have new : c ∈ cs.set n c := List.mem_iff_getElem.mpr ⟨n, by simpa using hn, by simp⟩
    rintro (⟨d, md, hd, e, me, he⟩ | ⟨rfl, rfl⟩)
    · obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp md
      by_cases e' : n = j
      · subst e'
        exact ⟨c, new, by rw [hex, hd], e, by rw [hedges]; exact List.mem_append_left _ me, he⟩
      · exact ⟨cs[j], List.mem_iff_getElem.mpr ⟨j, by simpa using hj, by
          rw [List.getElem_set, ite_eq_right e']⟩, hd, e, me, he⟩
    · exact ⟨c, new, hex, id, by rw [hedges]; simp, rfl⟩

/-- `vec![id; n]` over edge ids is `n` copies of `id`. -/
@[step]
theorem edge_ids.spec (id : eval.EdgeId) (n : Usize) :
    alloc.vec.from_elem_global eval.EdgeId.Insts.CoreCloneClone id n
      ⦃ v => v.val = List.replicate n.val id ⦄ := by
  have := alloc.vec.from_elem_global_spec eval.EdgeId.Insts.CoreCloneClone id n
    (by simp [eval.EdgeId.Insts.CoreCloneClone.clone])
  exact WP.spec_mono this fun v h => h.1

/-- `cover` records one revoked edge. If a node of the row is excluded, the
edge is flagged covered, and unless its audience revoked it or an endpoint is
excluded, it joins a context with its own exclusion set. Nothing else changes,
and both lists grow by at most one. -/
@[step]
theorem eval.cover.spec (edge : eval.Edge) (revoked : eval.Revoked) (es : Slice eval.Entry)
    (excluded : alloc.vec.Vec Bool) (c : eval.Coverage)
    (hrow : ∀ e ∈ es.val, e.node.val < excluded.val.length)
    (hi : edge.issuer.val < excluded.val.length) (hs : edge.subject.val < excluded.val.length)
    (hid : revoked.edge.val < c.covered.val.length)
    (hcs : c.contexts.val.length < Usize.max)
    (hes : ∀ x ∈ c.contexts.val, x.edges.val.length < Usize.max) :
    eval.cover edge revoked es excluded c ⦃ r =>
      r.covered.val.length = c.covered.val.length ∧
      (∀ i, flag r.covered.val i = true ↔ flag c.covered.val i = true ∨
        (i = revoked.edge.val ∧ ∃ e ∈ es.val, flag excluded.val e.node.val = true)) ∧
      (∀ i ex, Grouped r.contexts.val i ex ↔ Grouped c.contexts.val i ex ∨
        (i = revoked.edge.val ∧ ex = excluded.val ∧
          (∃ e ∈ es.val, flag excluded.val e.node.val = true) ∧
          edge.audience ∉ revoked.revokers.val ∧
          flag excluded.val edge.issuer.val = false ∧
          flag excluded.val edge.subject.val = false)) ∧
      r.contexts.val.length ≤ c.contexts.val.length + 1 ∧
      held r.contexts.val ≤ held c.contexts.val + 1 ⦄ := by
  unfold eval.cover
  dsimp only
  have hrow' : ∀ e ∈ es.val, e.node.val < excluded.deref.length := by
    simpa only [Slice.length, deref_val] using hrow
  have hi' : edge.issuer.val < excluded.deref.length := by
    simpa only [Slice.length, deref_val] using hi
  have hs' : edge.subject.val < excluded.deref.length := by
    simpa only [Slice.length, deref_val] using hs
  step as ⟨b, hb⟩
  rw [deref_val] at hb
  split
  · rename_i h
    have T := hb.mp h
    step as ⟨old, back, hold, hback⟩
    have hflag : ∀ i, flag (back true).val i = true ↔ flag c.covered.val i = true ∨
        (i = revoked.edge.val ∧ ∃ e ∈ es.val, flag excluded.val e.node.val = true) := by
      intro i
      rw [hback, alloc.vec.Vec.set_val_eq, flag_set hid]
      simp only [T, and_true]; tauto
    have hlen : (back true).val.length = c.covered.val.length := by rw [hback]; simp
    step as ⟨b1, hb1⟩
    rw [deref_val] at hb1
    split
    · rename_i h1
      rw [WP.spec_ok]
      have A := hb1.mp h1
      refine ⟨hlen, hflag, fun i ex => ⟨.inl, ?_⟩, by simp, by simp⟩
      · rintro (g | ⟨_, _, _, nA, _⟩)
        · exact g
        · exact absurd A nA
    · rename_i h1
      have A : edge.audience ∉ revoked.revokers.val := fun m => h1 (hb1.mpr m)
      step as ⟨b2, hb2⟩
      rw [deref_val] at hb2
      split
      · rename_i h2
        rw [WP.spec_ok]
        have E := hb2.mp h2
        refine ⟨hlen, hflag, fun i ex => ⟨.inl, ?_⟩, by simp, by simp⟩
        · rintro (g | ⟨_, _, _, _, e1, e2⟩)
          · exact g
          · rcases E with E | E
            · rw [E] at e1; cases e1
            · rw [E] at e2; cases e2
      · rename_i h2
        have E : flag excluded.val edge.issuer.val = false ∧
            flag excluded.val edge.subject.val = false := by
          have := fun m => h2 (hb2.mpr m)
          simpa [not_or] using this
        -- a context of its own, whichever branch opens it
        have opened : ∀ (v : alloc.vec.Vec eval.EdgeId) (cs : alloc.vec.Vec eval.Context),
            v.val = List.replicate 1 revoked.edge →
            cs.val = c.contexts.val ++ [{ excluded, edges := v }] →
            (∀ i ex, Grouped cs.val i ex ↔ Grouped c.contexts.val i ex ∨
              (i = revoked.edge.val ∧ ex = excluded.val)) ∧
            cs.val.length ≤ c.contexts.val.length + 1 ∧
            held cs.val ≤ held c.contexts.val + 1 := by
          intro v cs hv hcs'
          refine ⟨fun i ex => ?_, by rw [hcs']; simp, by rw [hcs', held_append]; simp [hv]⟩
          · rw [hcs', grouped_append, hv]
            simp only [List.replicate_one, List.mem_singleton, exists_eq_left]
            constructor
            · rintro (g | ⟨h1, h2⟩)
              · exact .inl g
              · exact .inr ⟨h2.symm, h1.symm⟩
            · rintro (g | ⟨h1, h2⟩)
              · exact .inl g
              · exact .inr ⟨h2.symm, h1.symm⟩
        split
        · rename_i hn
          have hpos : 0 < c.contexts.val.length := by scalar_tac
          step as ⟨i1, hi1⟩
          have hi1' : i1.val = c.contexts.val.length - 1 := by scalar_tac
          have hlast : i1.val < c.contexts.val.length := by omega
          step as ⟨last, hl⟩
          step as ⟨b3, hb3⟩
          rw [deref_val, deref_val] at hb3
          split
          · rename_i h3
            have same := hb3.mp h3
            step as ⟨last1, back1, hl1, hback1⟩
            have hl1' : last1 = last := by rw [hl1, hl]
            subst hl1'
            have : last1 ∈ c.contexts.val := by rw [hl1]; exact List.getElem_mem _
            have := hes _ this
            step as ⟨v, hv⟩
            refine ⟨hlen, hflag, fun i ex => ?_, by simp [hback1], ?_⟩
            · simp only [hback1, alloc.vec.Vec.set_val_eq]
              rw [grouped_set hlast (id := revoked.edge) (by rw [hl1]) (by simp only [hv, hl1])]
              simp only [T, A, E, not_false_eq_true, and_true, ← hl1, same]
            · simp only [hback1, alloc.vec.Vec.set_val_eq]
              rw [held_set hlast (by
                simp only [hv, List.length_append, List.length_singleton, ← hl1])]
          · step as ⟨v, hv⟩
            step as ⟨cs, hcs'⟩
            obtain ⟨h1, h2, h3⟩ := opened v cs hv hcs'
            refine ⟨hlen, hflag, fun i ex => ?_, h2, h3⟩
            rw [h1]; simp only [T, A, E, not_false_eq_true, and_true]
        · step as ⟨v, hv⟩
          step as ⟨cs, hcs'⟩
          obtain ⟨h1, h2, h3⟩ := opened v cs hv hcs'
          refine ⟨hlen, hflag, fun i ex => ?_, h2, h3⟩
          rw [h1]; simp only [T, A, E, not_false_eq_true, and_true]
  · rename_i h
    rw [WP.spec_ok]
    have T := fun t => h (hb.mpr t)
    refine ⟨rfl, fun i => ⟨.inl, ?_⟩, fun i ex => ⟨.inl, ?_⟩, by simp, by simp⟩
    · rintro (g | ⟨_, t⟩)
      · exact g
      · exact absurd t T
    · rintro (g | ⟨_, _, t, _⟩)
      · exact g
      · exact absurd t T

/-! ## Against the model -/

/-- `rows` hold the table `t`: every entry is `t`'s level, and every standing in
`t` has an entry. The one exception is a node's Admin over itself, which the
evaluator records only for the subjects it searched, so only the subject of some
edge must have it. -/
structure Holds (g : eval.Graph) (rows : List (alloc.vec.Vec eval.Entry)) (t : Table) : Prop where
  len : rows.length = g.about.val.length
  wf : RowsWf rows
  sound : ∀ s, ∀ e ∈ row rows s, e.level.val = enc (t.get s e.node.val) ∧ e.level.val ≠ 0
  complete : ∀ s x : Nat, (t.get s x).isSome = true →
    (x ≠ s ∨ ∃ e ∈ g.edges.val, e.subject.val = s) → ∃ e ∈ row rows s, e.node.val = x

/-- Edge `e` stands for delegation `h`. An edge carries no citation, so two
edges may stand for different delegations and still be equal. -/
structure Names (e : eval.Edge) (h : Delegation) : Prop where
  issuer : e.issuer.val = h.issuer
  audience : e.audience.val = h.audience
  subject : e.subject.val = h.subject
  power : e.power.val = enc (some h.power)

/-- The evaluator's input stands for the certificate set `S`: edge `i` is
delegation `i`, and `revoked` lists each revoked delegation once, with its
revokers. A revoker the graph has no node for may be missing, as it is in
`State`: it has no admin reach, so it covers no node but itself. -/
structure Represents (g : eval.Graph) (revoked : List eval.Revoked) (S : CertSet) : Prop where
  within : ∀ e ∈ g.edges.val, e.issuer.val < g.about.val.length ∧
    e.audience.val < g.about.val.length ∧ e.subject.val < g.about.val.length
  length : S.delegations.length = g.edges.val.length
  names : ∀ (i : Nat) e h, g.edges.val[i]? = some e → S.delegations[i]? = some h → Names e h
  targets : ∀ r ∈ revoked, r.edge.val < g.edges.val.length ∧
    ∀ k ∈ r.revokers.val, k.val < g.about.val.length
  once : ∀ r ∈ revoked, ∀ r' ∈ revoked, r.edge.val = r'.edge.val → r = r'
  revoked : ∀ (i : Nat) h (k : Nat), S.delegations[i]? = some h → k < g.about.val.length →
    ((∃ r ∈ S.revocations, r.revoke = h ∧ r.issuer = k) ↔
      ∃ r ∈ revoked, r.edge.val = i ∧ ∃ m ∈ r.revokers.val, m.val = k)

/-- The nodes covered for `h`, as flags. -/
def mask (S : CertSet) (n : Nat) (h : Delegation) : List Bool :=
  (List.range n).map fun x => covered S.revocations (reaches S) h x

/-- Within bounds, `mask` is the model's `covered`. -/
theorem flag_mask {S : CertSet} {n x : Nat} {h : Delegation} (hx : x < n) :
    flag (mask S n h) x = covered S.revocations (reaches S) h x := by
  rw [flag_eq (by simpa [mask] using hx)]
  simp [mask]

/-- Flags that agree with `covered` on every node are `mask`. -/
theorem eq_mask {S : CertSet} {n : Nat} {h : Delegation} {ex : List Bool} (hl : ex.length = n)
    (hf : ∀ x < n, flag ex x = true ↔ covered S.revocations (reaches S) h x = true) :
    ex = mask S n h := by
  apply List.ext_getElem (by simp [mask, hl])
  intro x h1 h2
  rw [← flag_eq h1, ← flag_eq h2, flag_mask (by omega), Bool.eq_iff_iff]
  exact hf x (by omega)

/-- What `coverage` must say of the set `S`.

- `flags`: an edge is flagged exactly when its revocations could take a route
  away.
- `contexts`: a flagged edge is in a context exactly when it could still be
  live, and the context's exclusion set is the nodes covered for it.
- `room`: a list of every context's edges fits in memory.

`Covers.dead` and `Covers.unflagged` say why that is enough. -/
structure Covers (g : eval.Graph) (S : CertSet) (c : eval.Coverage) : Prop where
  len : c.covered.val.length = g.edges.val.length
  flags : ∀ (i : Nat) h, S.delegations[i]? = some h → flag c.covered.val i = touched S h
  contexts : ∀ (i : Nat) h ex, S.delegations[i]? = some h → (Grouped c.contexts.val i ex ↔
    touched S h = true ∧ S.ground.revokedByAudience h = false ∧
      covered S.revocations (reaches S) h h.issuer = false ∧
      covered S.revocations (reaches S) h h.subject = false ∧
      ex = mask S g.about.val.length h)
  within : ∀ i ex, Grouped c.contexts.val i ex → i < g.edges.val.length
  room : held c.contexts.val ≤ Usize.max

section
variable {g : eval.Graph} {revoked : List eval.Revoked} {S : CertSet}
  {rows : List (alloc.vec.Vec eval.Entry)}

/-- `adminReach`, as a proposition. -/
theorem adminReach_iff {pos : Table} {k x : Nat} :
    adminReach pos k x = true ↔ x = k ∨ pos.get x k = some .admin := by
  simp [adminReach]

/-- A node of the graph is covered for delegation `i` exactly when a listed
revoker of edge `i` reaches it and it is not exempt. This is where a revoker
without a node is shown not to matter. -/
theorem covered_iff (rep : Represents g revoked S) (holds : Holds g rows (reaches S))
    {i : Nat} {h : Delegation} (hh : S.delegations[i]? = some h) {x : Nat}
    (hx : x < g.about.val.length) :
    covered S.revocations (reaches S) h x = true ↔
      ∃ r ∈ revoked, r.edge.val = i ∧ ∃ k ∈ r.revokers.val,
        adminReach (reaches S) k.val x = true ∧ exempt h k.val x = false := by
  rw [Threshold.covered_eq]
  constructor
  · rintro ⟨r, mr, hr, reach, ex⟩
    have hk : r.issuer < g.about.val.length := by
      by_cases e : x = r.issuer
      · rw [← e]; exact hx
      · rw [adminReach_iff, or_iff_right e] at reach
        obtain ⟨e', me', hn⟩ := holds.complete x r.issuer (by rw [reach]; rfl) (.inl (Ne.symm e))
        rw [← hn, ← holds.len]
        exact holds.wf.within x e' me'
    obtain ⟨r', mr', hi, k, mk, hk'⟩ := (rep.revoked i h r.issuer hh hk).mp ⟨r, mr, hr, rfl⟩
    exact ⟨r', mr', hi, k, mk, by rw [hk']; exact reach, by rw [hk']; exact ex⟩
  · rintro ⟨r, mr, hi, k, mk, reach, ex⟩
    obtain ⟨r', mr', hr, hk⟩ := (rep.revoked i h k.val hh ((rep.targets r mr).2 k mk)).mpr
      ⟨r, mr, hi, k, mk, rfl⟩
    exact ⟨r', mr', hr, by rw [hk]; exact reach, by rw [hk]; exact ex⟩

/-- A node's own list, with the node itself, is its admin reach in the model. -/
theorem reach_iff (holds : Holds g rows (reaches S)) {admin : List (alloc.vec.Vec eval.Node)}
    (hadm : ∀ (k : Nat) (x : eval.Node), x ∈ row admin k ↔
      x.val < rows.length ∧ AdminIn (row rows x.val) k)
    {k x : Nat} (hx : x < g.about.val.length) :
    (x = k ∨ ∃ y ∈ row admin k, y.val = x) ↔ adminReach (reaches S) k x = true := by
  rw [adminReach_iff]
  by_cases e : x = k
  · simp [e]
  · simp only [e, false_or]
    constructor
    · rintro ⟨y, my, rfl⟩
      obtain ⟨_, en, me, hn, hl⟩ := (hadm k y).mp my
      have := (holds.sound y.val en me).1
      rw [hl, hn] at this
      exact enc_injective (by rw [← this]; rfl)
    · intro ha
      have small : x < 2 ^ UScalarTy.Usize.numBits := by
        have := g.about.property; scalar_tac
      obtain ⟨en, me, hn⟩ := holds.complete x k (by rw [ha]; rfl) (.inl (Ne.symm e))
      refine ⟨UScalar.ofNatCore x small, (hadm k _).mpr ⟨?_, en, ?_, hn, ?_⟩, by simp⟩
      · simpa [holds.len] using hx
      · simpa using me
      · rw [(holds.sound x en me).1, hn, ha]; rfl

/-- `exclusion`'s flags for a listed edge are the nodes covered for its
delegation. -/
theorem excludes_iff (rep : Represents g revoked S) (holds : Holds g rows (reaches S))
    {admin : List (alloc.vec.Vec eval.Node)}
    (hadm : ∀ (k : Nat) (x : eval.Node), x ∈ row admin k ↔
      x.val < rows.length ∧ AdminIn (row rows x.val) k)
    {r : eval.Revoked} (mr : r ∈ revoked) {e : eval.Edge} {h : Delegation}
    (hh : S.delegations[r.edge.val]? = some h) (hn : Names e h) {x : Nat}
    (hx : x < g.about.val.length) :
    (∃ k ∈ r.revokers.val, Excludes e admin k.val x) ↔
      covered S.revocations (reaches S) h x = true := by
  have admin_iff : e.power.val = 4 ↔ h.power = .admin := by
    rw [hn.power]; cases h.power <;> simp [enc, Power.rank]
  have ex_iff : ∀ k : Nat, (¬((e.power.val = 4 ∧ k ≠ e.issuer.val ∧ k ≠ e.audience.val) ∧
      x = e.subject.val)) ↔ exempt h k x = false := by
    intro k
    rw [Bool.eq_false_iff, admin_iff, hn.issuer, hn.audience, hn.subject]
    simp [exempt, and_assoc]
  rw [covered_iff rep holds hh hx]
  constructor
  · rintro ⟨k, mk, reach, ex⟩
    exact ⟨r, mr, rfl, k, mk, (reach_iff holds hadm hx).mp reach, (ex_iff k.val).mp ex⟩
  · rintro ⟨r', mr', hi, k, mk, reach, ex⟩
    obtain rfl := rep.once r' mr' r mr hi
    exact ⟨k, mk, (reach_iff holds hadm hx).mpr reach, (ex_iff k.val).mpr ex⟩

/-- `touches` on the subject's row is `touched` in the model. -/
theorem touches_iff (holds : Holds g rows (reaches S)) {e : eval.Edge} (me : e ∈ g.edges.val)
    {h : Delegation} (hn : Names e h) :
    (∃ en ∈ row rows e.subject.val, flag (mask S g.about.val.length h) en.node.val = true) ↔
      touched S h = true := by
  rw [touched_iff, ← hn.subject]
  constructor
  · rintro ⟨en, men, hf⟩
    have hx := holds.wf.within _ en men
    rw [holds.len] at hx
    refine ⟨en.node.val, ?_, by rw [← flag_mask hx]; exact hf⟩
    obtain ⟨h1, h2⟩ := holds.sound _ en men
    cases ht : (reaches S).get e.subject.val en.node.val with
    | none => rw [ht] at h1; exact absurd h1 h2
    | some _ => rfl
  · rintro ⟨x, stands, cov⟩
    obtain ⟨en, men, rfl⟩ := holds.complete _ x stands (.inr ⟨e, me, rfl⟩)
    have hx := holds.wf.within _ en men
    rw [holds.len] at hx
    exact ⟨en, men, by rw [flag_mask hx]; exact cov⟩

/-- An edge no entry lists is untouched. -/
theorem listed_of_touched (rep : Represents g revoked S) (holds : Holds g rows (reaches S))
    {i : Nat} {h : Delegation} (hh : S.delegations[i]? = some h) (t : touched S h = true) :
    ∃ r ∈ revoked, r.edge.val = i := by
  obtain ⟨x, stands, cov⟩ := touched_iff.mp t
  have hi : i < g.edges.val.length := by
    rw [← rep.length]; exact (List.getElem?_eq_some_iff.mp hh).1
  have hn := rep.names i _ h (List.getElem?_eq_getElem hi) hh
  obtain ⟨en, men, rfl⟩ := holds.complete _ x stands
    (.inr ⟨g.edges.val[i], List.getElem_mem hi, hn.subject⟩)
  have hx := holds.wf.within _ en men
  rw [holds.len] at hx
  obtain ⟨r, mr, hr, _⟩ := (covered_iff rep holds hh hx).mp cov
  exact ⟨r, mr, hr⟩

/-- The audience is a listed revoker exactly when it revoked the delegation. -/
theorem audience_iff (rep : Represents g revoked S) {r : eval.Revoked} (mr : r ∈ revoked)
    {e : eval.Edge} (me : e ∈ g.edges.val) {h : Delegation}
    (hh : S.delegations[r.edge.val]? = some h) (hn : Names e h) :
    e.audience ∈ r.revokers.val ↔ S.ground.revokedByAudience h = true := by
  have ha := (rep.within e me).2.1
  rw [Threshold.revokedByAudience_iff, ← hn.audience, rep.revoked _ h _ hh ha]
  constructor
  · exact fun m => ⟨r, mr, rfl, _, m, rfl⟩
  · rintro ⟨r', mr', hi, m, mm, hm⟩
    obtain rfl := rep.once r' mr' r mr hi
    rwa [← usize_ext.mpr hm]

end

/-- `coverage`'s loop invariant: what `Covers` says, for the edges the first `j`
entries list. -/
structure CoversUpTo (g : eval.Graph) (revoked : List eval.Revoked) (S : CertSet) (j : Nat)
    (c : eval.Coverage) : Prop where
  len : c.covered.val.length = g.edges.val.length
  flags : ∀ (i : Nat) h, S.delegations[i]? = some h → (flag c.covered.val i = true ↔
    (∃ r ∈ revoked.take j, r.edge.val = i) ∧ touched S h = true)
  contexts : ∀ (i : Nat) h ex, S.delegations[i]? = some h → (Grouped c.contexts.val i ex ↔
    (∃ r ∈ revoked.take j, r.edge.val = i) ∧
      touched S h = true ∧ S.ground.revokedByAudience h = false ∧
      covered S.revocations (reaches S) h h.issuer = false ∧
      covered S.revocations (reaches S) h h.subject = false ∧
      ex = mask S g.about.val.length h)
  within : ∀ i ex, Grouped c.contexts.val i ex → i < g.edges.val.length
  room : c.contexts.val.length ≤ j ∧ held c.contexts.val ≤ j

/-- _`coverage` refines the model._ Given stratum 1's rows, it flags exactly the
revoked edges whose revocations could take a route away, and puts exactly those
that could still be live into contexts, each under the nodes covered for it. It
never panics. -/
@[step]
theorem eval.coverage.spec (g : eval.Graph) (revoked : Slice eval.Revoked)
    (rows : Slice (alloc.vec.Vec eval.Entry)) (S : CertSet)
    (rep : Represents g revoked.val S) (holds : Holds g rows.val (reaches S)) :
    eval.coverage g revoked rows ⦃ c => Covers g S c ⦄ := by
  unfold eval.coverage
  have wf := holds.wf
  step as ⟨admin, hal, hadm⟩
  step as ⟨cov0, hcov0⟩
  unfold eval.coverage_loop
  apply loop.spec_decr_nat (fun p => revoked.length - p.2.val)
    (fun p => p.2.val ≤ revoked.length ∧ CoversUpTo g revoked.val S p.2.val p.1)
  · rintro ⟨c, j⟩ ⟨hj, inv⟩
    simp only at hj inv ⊢
    unfold eval.coverage_loop.body
    dsimp only
    split
    · rename_i hlt
      have hjl : j.val < revoked.val.length := by scalar_tac
      step as ⟨r, hr⟩
      have mr : r ∈ revoked.val := by rw [hr]; exact List.getElem_mem _
      obtain ⟨hre, hrk⟩ := rep.targets r mr
      step as ⟨e, he⟩
      have me : e ∈ g.edges.val := by rw [he]; exact List.getElem_mem _
      obtain ⟨wi, wa, ws⟩ := rep.within e me
      obtain ⟨h, hh⟩ : ∃ h, S.delegations[r.edge.val]? = some h :=
        ⟨_, List.getElem?_eq_getElem (by rw [rep.length]; exact hre)⟩
      have hn : Names e h := rep.names _ e h (by rw [he]; exact List.getElem?_eq_getElem hre) hh
      have hlen := holds.len
      step with eval.exclusion.spec as ⟨ex, hexl, hex⟩
      · intro k mk; rw [deref_val] at mk ⊢; rw [hal, hlen]; exact hrk k mk
      · intro k x mx; rw [deref_val] at mx ⊢; rw [hal]; exact ((hadm k x).mp mx).1
      rw [deref_val] at hexl
      have hexl' : ex.val.length = g.about.val.length := by rw [hexl, hal, hlen]
      have hmask : ex.val = mask S g.about.val.length h := eq_mask hexl' fun x hx => by
        rw [hex, deref_val, deref_val]
        exact excludes_iff rep holds hadm mr hh hn hx
      step as ⟨v, hv⟩
      have hvr : v.val = row rows.val e.subject.val := by
        rw [row_eq (by rw [hlen]; exact ws), hv]
      have hT := touches_iff holds me hn
      rw [← hmask, ← hvr] at hT
      have hA := audience_iff rep mr me hh hn
      have hI : flag ex.val e.issuer.val = covered S.revocations (reaches S) h h.issuer := by
        rw [hmask, flag_mask wi, hn.issuer]
      have hS : flag ex.val e.subject.val = covered S.revocations (reaches S) h h.subject := by
        rw [hmask, flag_mask ws, hn.subject]
      have hroom := inv.room
      have hid : r.edge.val < c.covered.val.length := by rw [inv.len]; exact hre
      have hcs : c.contexts.val.length < Usize.max := by
        have := hroom.1; scalar_tac
      have hes : ∀ x ∈ c.contexts.val, x.edges.val.length < Usize.max := fun x mx => by
        have := le_held mx; have := hroom.2; scalar_tac
      step with eval.cover.spec as ⟨c1, h1, h2, h3, h4, h5⟩
      · intro en men
        rw [deref_val, hvr] at men
        rw [hexl', ← hlen]
        exact wf.within _ en men
      rw [deref_val] at h2 h3
      step as ⟨j1, hj1⟩
      -- one more entry lists one more edge
      have listed : ∀ i : Nat, (∃ r ∈ revoked.val.take (j.val + 1), r.edge.val = i) ↔
          (∃ r ∈ revoked.val.take j.val, r.edge.val = i) ∨ i = r.edge.val := by
        intro i
        constructor
        · rintro ⟨r', mr', hi⟩
          rcases (mem_take_succ hjl).mp mr' with mr' | rfl
          · exact .inl ⟨r', mr', hi⟩
          · exact .inr (by rw [hr]; exact hi.symm)
        · rintro (⟨r', mr', hi⟩ | rfl)
          · exact ⟨r', (mem_take_succ hjl).mpr (.inl mr'), hi⟩
          · exact ⟨r, (mem_take_succ hjl).mpr (.inr hr), rfl⟩
      have hA' : e.audience ∉ r.revokers.val ↔ S.ground.revokedByAudience h = false := by
        rw [hA, Bool.not_eq_true]
      refine ⟨by scalar_tac, ⟨by rw [h1, inv.len], fun i h' hh' => ?_, fun i h' ex' hh' => ?_,
        fun i ex' g => ?_, by omega, ?_⟩, by scalar_tac⟩
      · rw [h2, inv.flags i h' hh', hj1, listed, hT]
        by_cases e' : i = r.edge.val
        · subst e'
          obtain rfl : h = h' := Option.some.inj (hh.symm.trans hh')
          tauto
        · simp [e']
      · rw [h3, inv.contexts i h' ex' hh', hj1, listed, hT, hA', hI, hS]
        by_cases e' : i = r.edge.val
        · subst e'
          obtain rfl : h = h' := Option.some.inj (hh.symm.trans hh')
          rw [hmask]
          tauto
        · simp [e']
      · rcases (h3 i ex').mp g with g | ⟨rfl, _⟩
        · exact inv.within i ex' g
        · exact hre
      · rw [hj1]; have := hroom.2; omega
    · rename_i hend
      rw [WP.spec_ok]
      have all : revoked.val.take j.val = revoked.val := List.take_of_length_le (by scalar_tac)
      refine ⟨inv.len, fun i h hh => ?_, fun i h ex hh => ?_, inv.within,
        by have := inv.room.2; scalar_tac⟩
      · rw [Bool.eq_iff_iff, inv.flags i h hh, all]
        exact ⟨fun t => t.2, fun t => ⟨listed_of_touched rep holds hh t, t⟩⟩
      · rw [inv.contexts i h ex hh, all]
        exact ⟨fun t => t.2, fun t => ⟨listed_of_touched rep holds hh t.1, t⟩⟩
  · refine ⟨by simp, ⟨by simp [hcov0], fun i h _ => ?_, fun i h ex _ => ?_, fun i ex => ?_, ?_⟩⟩
    · simp [hcov0, flag_replicate]
    · simp [Grouped]
    · simp [Grouped]
    · simp [held]

/-! ## What the later passes may assume -/

/-- _An unflagged edge may be treated as unrevoked._ Over any edges of the set
it is grounded as if nothing were excluded, and if its audience revoked it then
it has no route anyway. -/
theorem Covers.unflagged {g : eval.Graph} {S : CertSet} {c : eval.Coverage} (cov : Covers g S c)
    {i : Nat} {h : Delegation} (hh : S.delegations[i]? = some h)
    (hf : flag c.covered.val i = false) {E : List Keyline.Edge}
    (hE : ∀ e ∈ E, e.1 ∈ S.delegations) :
    S.ground.grounded E h = (Keyline.level S.bound E fun _ => false).get h.subject h.issuer ∧
      (S.ground.revokedByAudience h = true → S.ground.grounded E h = none) := by
  have mh := List.mem_of_getElem? hh
  have un : touched S h = false := by rw [← cov.flags i h hh]; exact hf
  exact ⟨grounded_of_untouched un mh hE, fun ra => ungrounded_of_audience un mh ra hE⟩

/-- _A flagged edge in no context is dead,_ whatever edges are live: its
audience revoked it, or it has no route. -/
theorem Covers.dead {g : eval.Graph} {S : CertSet} {c : eval.Coverage} (cov : Covers g S c)
    {i : Nat} {h : Delegation} (hh : S.delegations[i]? = some h)
    (hf : flag c.covered.val i = true) (out : ∀ ex, ¬Grouped c.contexts.val i ex)
    (E : List Keyline.Edge) :
    S.ground.revokedByAudience h = true ∨ S.ground.grounded E h = none := by
  have t : touched S h = true := by rw [← cov.flags i h hh]; exact hf
  cases ra : S.ground.revokedByAudience h with
  | true => exact .inl rfl
  | false =>
    refine .inr (grounded_of_covered_endpoint ?_)
    cases hi : covered S.revocations (reaches S) h h.issuer with
    | true => exact .inl rfl
    | false =>
      cases hs : covered S.revocations (reaches S) h h.subject with
      | true => exact .inr rfl
      | false => exact absurd ((cov.contexts i h _ hh).mpr ⟨t, ra, hi, hs, rfl⟩) (out _)

end keyline_kernel
