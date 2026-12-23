import Keyline.Proof.Shortcuts
import Refinement.Positive

/-!
# Reading an issuer's level

The passes of stratum 2 search, and then ask what level each edge's issuer has
over the edge's subject. This file proves `level_in`, the binary search in a row,
and `issuer_level`; and the small passes over the edges: `uncovered`, `grounded`,
`lower_caps` and `raise`.
-/

open Aeneas Aeneas.Std Result Keyline Keyline.Refinement

namespace keyline_kernel

/-- A level is `NONE` exactly when it is 0. -/
theorem eq_none {l : U8} : l = eval.NONE ↔ l.val = 0 := by
  constructor
  · rintro rfl; simp [eval.NONE]
  · intro h; apply UScalar.eq_of_val_eq; simp [eval.NONE, h]

/-- A level is not `NONE` exactly when it is not 0. -/
theorem ne_none {l : U8} : (l != eval.NONE) = true ↔ l.val ≠ 0 := by
  rw [bne_iff_ne, ne_eq, eq_none]

/-- Within the list, `cap` reads the entry. -/
theorem cap_eq {caps : List U8} {i : Nat} (h : i < caps.length) : cap caps i = caps[i].val := by
  simp [cap, h]

/-- `cap` past the end is 0. -/
theorem cap_out {caps : List U8} {i : Nat} (h : caps.length ≤ i) : cap caps i = 0 := by
  simp [cap, List.getElem?_eq_none h]

/-- `cap` of a list with one more entry. -/
theorem cap_append {caps : List U8} {c : U8} {i : Nat} :
    cap (caps ++ [c]) i = if i = caps.length then c.val else cap caps i := by
  unfold cap
  split
  · rename_i h; subst h; simp
  · rename_i h
    rcases Nat.lt_or_ge i caps.length with hi | hi
    · rw [List.getElem?_append_left hi]
    · rw [List.getElem?_eq_none hi, List.getElem?_eq_none (by simp; omega)]

/-- _`level_in` reads a node's level from a row,_ and gives `NONE` for a node the
row does not name. -/
@[step]
theorem eval.level_in.spec {n : Nat} (es : Slice eval.Entry) (node : eval.Node)
    (ok : RowOk n es.val) : eval.level_in es node ⦃ r => r.val = lev es.val node.val ⦄ := by
  unfold eval.level_in
  dsimp only
  have order : ∀ (i j : Nat) (hi : i < es.val.length) (hj : j < es.val.length), i ≤ j →
      es.val[i].node.val ≤ es.val[j].node.val := by
    intro i j hi hj h
    rcases Nat.lt_or_eq_of_le h with h | h
    · exact Nat.le_of_lt (List.pairwise_iff_getElem.mp ok.sorted i j hi hj h)
    · subst h; exact Nat.le_refl _
  apply WP.spec_bind (Pₘ := fun r : eval.Node × Usize => r.1 = node ∧
    r.2.val ≤ es.val.length ∧ ∀ (j : Nat) (hj : j < es.val.length),
      (j < r.2.val → es.val[j].node.val < node.val) ∧
        (r.2.val ≤ j → node.val ≤ es.val[j].node.val))
  · unfold eval.level_in_loop
    apply loop.spec_decr_nat (fun p => p.2.2.val - p.2.1.val)
      (fun p => p.1 = node ∧ p.2.1.val ≤ p.2.2.val ∧ p.2.2.val ≤ es.val.length ∧
        ∀ (j : Nat) (hj : j < es.val.length),
          (j < p.2.1.val → es.val[j].node.val < node.val) ∧
            (p.2.2.val ≤ j → node.val ≤ es.val[j].node.val))
    · rintro ⟨k, lo, hi⟩ ⟨hk, h1, h2, inv⟩
      simp only at hk h1 h2 inv ⊢
      subst hk
      unfold eval.level_in_loop.body
      split
      · rename_i hlt
        have hlt' : lo.val < hi.val := by scalar_tac
        step as ⟨d, hd⟩
        step as ⟨d2, hd2⟩
        step as ⟨mid, hmid⟩
        have hml : mid.val < es.val.length := by scalar_tac
        step as ⟨e, he⟩
        split
        · rename_i hl
          have hl' : e.node.val < k.val := by scalar_tac
          step as ⟨lo1, hlo1⟩
          refine ⟨by scalar_tac, h2, fun j hj => ⟨fun hjl => ?_, (inv j hj).2⟩, by scalar_tac⟩
          have := order j mid.val hj hml (by omega)
          rw [← he] at this; omega
        · rename_i hl
          have hl' : k.val ≤ e.node.val := by scalar_tac
          rw [WP.spec_ok]
          refine ⟨rfl, by scalar_tac, by scalar_tac, fun j hj =>
            ⟨(inv j hj).1, fun hjl => ?_⟩, by scalar_tac⟩
          have := order mid.val j hml hj hjl
          rw [← he] at this; omega
      · rename_i hend
        rw [WP.spec_ok]
        have : lo.val = hi.val := by scalar_tac
        exact ⟨rfl, by simp only; omega, fun j hj =>
          ⟨(inv j hj).1, fun h => (inv j hj).2 (by simp only at h; omega)⟩⟩
    · exact ⟨rfl, by simp, by simp, fun j hj => ⟨by simp, fun c => by simp at c; omega⟩⟩
  rintro ⟨k, lo⟩ ⟨hk, h1, inv⟩
  simp only at hk h1 inv ⊢
  subst hk
  -- a node the row names is where the search stopped
  have found : ∀ e ∈ es.val, e.node.val = k.val → ∃ h : lo.val < es.val.length,
      es.val[lo.val] = e := by
    intro e me hn
    obtain ⟨j, hj, rfl⟩ := List.mem_iff_getElem.mp me
    have := (inv j hj).1
    have hl : lo.val ≤ j := by by_contra c; have := this (by omega); omega
    refine ⟨by omega, ?_⟩
    rcases Nat.lt_or_eq_of_le hl with h | h
    · have a := List.pairwise_iff_getElem.mp ok.sorted lo.val j (by omega) hj h
      have b := (inv lo.val (by omega)).2 (Nat.le_refl _)
      omega
    · simp only [h]
  have absent : (∀ e ∈ es.val, e.node.val ≠ k.val) → lev es.val k.val = 0 := by
    intro h
    by_contra c
    obtain ⟨e, me, hn, _⟩ := entry_of_lev c
    exact h e me hn
  change WP.spec (if lo < es.len then (do
    let e ← es.index_usize lo
    let b ← eval.Node.Insts.CoreCmpPartialEqNode.eq e.node k
    if b then Result.ok e.level else Result.ok eval.NONE) else Result.ok eval.NONE) _
  split
  · rename_i hlt
    have hl : lo.val < es.val.length := by scalar_tac
    step as ⟨e, he⟩
    step as ⟨b, hb⟩
    split
    · rename_i h
      rw [WP.spec_ok, ← hb.mp h, lev_eq ok (by rw [he]; exact List.getElem_mem _)]
    · rename_i h
      rw [WP.spec_ok, absent]
      · simp [eval.NONE]
      · intro e' me' hn
        obtain ⟨_, h'⟩ := found e' me' hn
        exact h (hb.mpr (by rw [he, h', hn]))
  · rename_i hend
    rw [WP.spec_ok, absent]
    · simp [eval.NONE]
    · intro e' me' hn
      obtain ⟨h', _⟩ := found e' me' hn
      scalar_tac

/-- _`issuer_level` is the level of an edge's issuer over its subject._ -/
@[step]
theorem eval.issuer_level.spec {n : Nat} (g : eval.Graph) (rows : Slice (alloc.vec.Vec eval.Entry))
    (h : eval.EdgeId) {e : eval.Edge} (he : g.edges.val[h.val]? = some e)
    (hs : e.subject.val < rows.val.length) (ok : ∀ s, RowOk n (row rows.val s)) :
    eval.issuer_level g rows h
      ⦃ r => r.val = lev (row rows.val e.subject.val) e.issuer.val ⦄ := by
  unfold eval.issuer_level
  obtain ⟨hh, hget⟩ := List.getElem?_eq_some_iff.mp he
  step as ⟨e', he'⟩
  obtain rfl : e' = e := by rw [he', hget]
  step as ⟨v, hv⟩
  have hvr : v.val = row rows.val e'.subject.val := by rw [row_eq hs, hv]
  have okv : RowOk n v.deref.val := by rw [deref_val, hvr]; exact ok _
  step as ⟨r, hr⟩
  rw [hr, deref_val, hvr]

/-- `uncovered` gives each unflagged edge its power, and `NONE` to the rest. -/
@[step]
theorem eval.uncovered.spec (g : eval.Graph) (covered : Slice Bool)
    (hl : covered.val.length = g.edges.val.length) :
    eval.uncovered g covered ⦃ r => r.val.length = g.edges.val.length ∧
      ∀ (i : Nat) e, g.edges.val[i]? = some e →
        cap r.val i = if flag covered.val i = true then 0 else e.power.val ⦄ := by
  unfold eval.uncovered eval.uncovered_loop
  apply loop.spec_decr_nat (fun p => g.edges.length - p.2.val)
    (fun p => p.2.val ≤ g.edges.length ∧ p.1.val.length = p.2.val ∧
      ∀ (i : Nat) e, i < p.2.val → g.edges.val[i]? = some e →
        cap p.1.val i = if flag covered.val i = true then 0 else e.power.val)
  · rintro ⟨out, h⟩ ⟨hh, len, inv⟩
    simp only at hh len inv ⊢
    unfold eval.uncovered_loop.body
    dsimp only
    split
    · rename_i hlt
      have hil : h.val < g.edges.val.length := by scalar_tac
      have hic : h.val < covered.val.length := by omega
      step as ⟨b, hb⟩
      have hf : flag covered.val h.val = b := by rw [flag_eq hic, hb]
      have room : out.length < Usize.max := by scalar_tac
      split
      · rename_i t
        step as ⟨out1, ho⟩
        step as ⟨h1, hh1⟩
        refine ⟨by scalar_tac, by rw [ho]; simp; omega, fun i e hi he => ?_, by scalar_tac⟩
        rw [ho, cap_append]
        split
        · rename_i c; rw [c, len, hf, t]; simp [eval.NONE]
        · exact inv i e (by omega) he
      · rename_i t
        step as ⟨d, hd⟩
        step as ⟨out1, ho⟩
        step as ⟨h1, hh1⟩
        refine ⟨by scalar_tac, by rw [ho]; simp; omega, fun i e hi he => ?_, by scalar_tac⟩
        rw [ho, cap_append]
        split
        · rename_i c
          obtain rfl : d = e := by
            rw [c, len, List.getElem?_eq_getElem hil] at he
            rw [hd]; exact Option.some.inj he
          rw [c, len, hf, ite_eq_right t]
        · exact inv i e (by omega) he
    · rename_i hend
      rw [WP.spec_ok]
      have : h.val = g.edges.val.length := by scalar_tac
      exact ⟨by omega, fun i e he =>
        inv i e (by rw [this]; exact (List.getElem?_eq_some_iff.mp he).1) he⟩
  · simp

/-- `grounded` keeps the entry of each edge whose issuer has standing over its
subject, and gives `NONE` to the rest. -/
@[step]
theorem eval.grounded.spec {n : Nat} (g : eval.Graph) (usable : Slice U8)
    (rows : Slice (alloc.vec.Vec eval.Entry))
    (hl : usable.val.length = g.edges.val.length)
    (hs : ∀ e ∈ g.edges.val, e.subject.val < rows.val.length)
    (ok : ∀ s, RowOk n (row rows.val s)) :
    eval.grounded g usable rows ⦃ r => r.val.length = g.edges.val.length ∧
      ∀ (i : Nat) e, g.edges.val[i]? = some e →
        cap r.val i = if lev (row rows.val e.subject.val) e.issuer.val = 0 then 0
          else cap usable.val i ⦄ := by
  unfold eval.grounded eval.grounded_loop
  apply loop.spec_decr_nat (fun p => g.edges.length - p.2.val)
    (fun p => p.2.val ≤ g.edges.length ∧ p.1.val.length = p.2.val ∧
      ∀ (i : Nat) e, i < p.2.val → g.edges.val[i]? = some e →
        cap p.1.val i = if lev (row rows.val e.subject.val) e.issuer.val = 0 then 0
          else cap usable.val i)
  · rintro ⟨out, h⟩ ⟨hh, len, inv⟩
    simp only at hh len inv ⊢
    unfold eval.grounded_loop.body
    dsimp only
    split
    · rename_i hlt
      have hil : h.val < g.edges.val.length := by scalar_tac
      have hiu : h.val < usable.val.length := by omega
      have he := List.getElem?_eq_getElem hil
      have hse := hs _ (List.getElem_mem hil)
      have room : out.length < Usize.max := by scalar_tac
      step with eval.issuer_level.spec g rows h he hse ok as ⟨l, hlv⟩
      split
      · rename_i t
        have t := ne_none.mp t
        step as ⟨u, hu⟩
        step as ⟨out1, ho⟩
        step as ⟨h1, hh1⟩
        refine ⟨by scalar_tac, by rw [ho]; simp; omega, fun i e hi he' => ?_, by scalar_tac⟩
        rw [ho, cap_append]
        split
        · rename_i c
          rw [c, len, he] at he'
          rw [← Option.some.inj he', ← hlv, ite_eq_right t, c, len, cap_eq hiu, hu]
        · exact inv i e (by omega) he'
      · rename_i t
        have t : l.val = 0 := by by_contra c; exact t (ne_none.mpr c)
        step as ⟨out1, ho⟩
        step as ⟨h1, hh1⟩
        refine ⟨by scalar_tac, by rw [ho]; simp; omega, fun i e hi he' => ?_, by scalar_tac⟩
        rw [ho, cap_append]
        split
        · rename_i c
          rw [c, len, he] at he'
          rw [← Option.some.inj he', ← hlv, ite_eq_left t]; simp [eval.NONE]
        · exact inv i e (by omega) he'
    · rename_i hend
      rw [WP.spec_ok]
      have : h.val = g.edges.val.length := by scalar_tac
      exact ⟨by omega, fun i e he =>
        inv i e (by rw [this]; exact (List.getElem?_eq_some_iff.mp he).1) he⟩
  · simp

/-- `lower_caps` lowers each listed edge to at most `Relay`, and no other. -/
@[step]
theorem eval.lower_caps.spec (edges : Slice eval.EdgeId) (caps : Slice U8)
    (hb : ∀ y ∈ edges.val, y.val < caps.val.length) :
    eval.lower_caps edges caps ⦃ r => r.val.length = caps.val.length ∧
      ∀ i : Nat, ((∃ y ∈ edges.val, y.val = i) → cap r.val i = min (cap caps.val i) 1) ∧
        ((¬∃ y ∈ edges.val, y.val = i) → cap r.val i = cap caps.val i) ⦄ := by
  unfold eval.lower_caps eval.lower_caps_loop
  apply loop.spec_decr_nat (fun p => edges.length - p.2.val)
    (fun p => p.2.val ≤ edges.length ∧ p.1.val.length = caps.val.length ∧
      ∀ i : Nat, ((∃ y ∈ edges.val.take p.2.val, y.val = i) →
          cap p.1.val i = min (cap caps.val i) 1) ∧
        ((¬∃ y ∈ edges.val.take p.2.val, y.val = i) → cap p.1.val i = cap caps.val i))
  · rintro ⟨cs, k⟩ ⟨hk, len, inv⟩
    simp only at hk len inv ⊢
    unfold eval.lower_caps_loop.body
    dsimp only
    split
    · rename_i hlt
      have hkl : k.val < edges.val.length := by scalar_tac
      step as ⟨y, hy⟩
      have hyb := hb y (by rw [hy]; exact List.getElem_mem _)
      have hyc : y.val < cs.val.length := by omega
      step as ⟨c, hc⟩
      step as ⟨c1, hc1⟩
      step as ⟨cs1, hcs1⟩
      step as ⟨k1, hk1⟩
      have hv : c1.val = min (cap cs.val y.val) 1 := by rw [hc1, cap_eq hyc, hc]; simp [eval.RELAY]
      have now : c1.val = min (cap caps.val y.val) 1 := by
        rw [hv]
        by_cases t : ∃ z ∈ edges.val.take k.val, z.val = y.val
        · rw [(inv y.val).1 t]; omega
        · rw [(inv y.val).2 t]
      refine ⟨by scalar_tac, by rw [hcs1]; simp [len], fun i => ?_, by scalar_tac⟩
      rw [hk1, hcs1, Slice.set_val_eq, cap_set hyc]
      by_cases e : i = y.val
      · subst e
        refine ⟨by simp [now], fun t => absurd ?_ t⟩
        exact ⟨y, (mem_take_succ hkl).mpr (.inr hy), rfl⟩
      · rw [ite_eq_right e]
        have : (∃ z ∈ edges.val.take (k.val + 1), z.val = i) ↔
            ∃ z ∈ edges.val.take k.val, z.val = i := by
          constructor
          · rintro ⟨z, mz, rfl⟩
            rcases (mem_take_succ hkl).mp mz with mz | h
            · exact ⟨z, mz, rfl⟩
            · exact absurd (by rw [h, ← hy]) e
          · rintro ⟨z, mz, h⟩
            exact ⟨z, (mem_take_succ hkl).mpr (.inl mz), h⟩
        exact ⟨fun z mz h => (inv i).1 (this.mp ⟨z, mz, h⟩), fun t => (inv i).2 (by rwa [← this])⟩
    · rename_i hend
      rw [WP.spec_ok]
      rw [List.take_of_length_le (by scalar_tac)] at inv
      exact ⟨len, inv⟩
  · simp

/-- `raise` returns the greater level, and whether it rose. -/
@[step]
theorem eval.raise.spec (c l : U8) :
    eval.raise c l ⦃ r => (r.1 = true ↔ c.val < l.val) ∧ r.2.val = max c.val l.val ⦄ := by
  unfold eval.raise
  split
  · rename_i h
    rw [WP.spec_ok]
    have : c.val < l.val := by scalar_tac
    exact ⟨by simp [this], by simp only; omega⟩
  · rename_i h
    rw [WP.spec_ok]
    have : ¬c.val < l.val := by scalar_tac
    exact ⟨by simp [this], by simp only; omega⟩

end keyline_kernel
